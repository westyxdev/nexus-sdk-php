<?php

declare(strict_types=1);

namespace WestyxNexus;

use WestyxNexus\Exceptions\NexusException;

/**
 * Materialises `file`-type secrets on disk for consumers that need a path
 * rather than a value - TLS certificates, private keys, service-account JSON.
 *
 * Every client gets its own directory, created with an unguessable random name
 * and mode 0700. Each file is staged inside that private directory via
 * exclusive create (O_EXCL), restricted to mode 0600 before any secret bytes
 * are written, written in full and flushed, then atomically moved into place
 * with rename() so concurrent readers never observe ENOENT or a truncated file
 * and a planted symlink at the target path is replaced rather than followed.
 * Process-global umask() is never mutated.
 */
final class SecretFileStore
{
    /**
     * Directories to remove at process exit if a client never cleaned up.
     *
     * @var array<string, string> registry token => directory path
     */
    private static array $pendingCleanup = [];

    private static bool $shutdownHookRegistered = false;

    private ?string $directory = null;

    /** @var array<string, string> secret key => absolute file path */
    private array $paths = [];

    /** Registry token for this instance's entry in self::$pendingCleanup. */
    private readonly string $token;

    /** Per-store HMAC key so filenames cannot be recovered by offline dictionary attack. */
    private readonly string $storeKey;

    public function __construct()
    {
        $this->token = bin2hex(random_bytes(8));
        $this->storeKey = random_bytes(32);
    }

    public function __destruct()
    {
        $this->cleanup();
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: SecretFileStore cannot be cloned');
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        return ['count' => count($this->paths)];
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('nexus: SecretFileStore cannot be unserialized');
    }

    /**
     * Write the file-type secrets of a snapshot, and remove the files of keys
     * that have disappeared from it.
     *
     * @param array<array-key, mixed> $secrets the `secrets` map of a sync payload
     */
    public function sync(#[\SensitiveParameter] array $secrets): void
    {
        $active = [];

        foreach ($secrets as $key => $entry) {
            if (!is_array($entry) || ($entry['type'] ?? 'text') !== 'file') {
                continue;
            }
            $value = $entry['value'] ?? null;
            if (!is_string($value)) {
                continue;
            }
            $active[] = (string) $key;
            $this->write((string) $key, $value);
        }

        foreach (array_diff(array_keys($this->paths), $active) as $stale) {
            $this->remove($stale);
        }
    }

    /** The path of a materialised file secret, or null when there is none. */
    public function path(string $key): ?string
    {
        return $this->paths[$key] ?? null;
    }

    /**
     * Remove every file and the private directory. Safe to call more than once.
     */
    public function cleanup(): void
    {
        foreach (array_keys($this->paths) as $key) {
            $this->remove($key);
        }

        if ($this->directory !== null) {
            self::removeDirectory($this->directory);
            $this->directory = null;
        }

        unset(self::$pendingCleanup[$this->token]);
    }

    /**
     * Stage one secret to a private temp file and atomically replace the target.
     */
    private function write(string $key, #[\SensitiveParameter] string $value): void
    {
        $dir = $this->directoryPath();
        $path = $dir . '/' . substr(hash_hmac('sha256', $key, $this->storeKey), 0, 32);
        $tmp = $dir . '/.tmp-' . bin2hex(random_bytes(12));

        $handle = @fopen($tmp, 'xb');
        if ($handle === false) {
            throw new NexusException('nexus: could not create the temporary file for a file-type secret');
        }

        $staged = false;

        try {
            self::enforceFilePermissions($tmp);
            self::writeAll($handle, $value);
            $staged = true;
        } finally {
            fclose($handle);
            if (!$staged) {
                @unlink($tmp); // nosemgrep: php.lang.security.unlink-use.unlink-use -- $tmp is a random filename inside this store's private 0700 directory
            }
        }

        // rename() atomically replaces any existing regular file or planted symlink without following it.
        if (@rename($tmp, $path) === false) {
            @unlink($tmp); // nosemgrep: php.lang.security.unlink-use.unlink-use -- $tmp is a random filename inside this store's private 0700 directory

            throw new NexusException('nexus: could not replace the file-type secret at its temporary path');
        }

        $this->paths[$key] = $path;
    }

    private static function enforceFilePermissions(string $tmp): void
    {
        if (DIRECTORY_SEPARATOR !== '/') {
            return;
        }
        if (@chmod($tmp, 0o600) === false) {
            throw new NexusException('nexus: could not restrict permissions on the temporary file for a file-type secret');
        }
        clearstatcache(true, $tmp);
        $perms = @fileperms($tmp);
        if ($perms === false || ($perms & 0o777) !== 0o600) {
            throw new NexusException('nexus: temporary file for a file-type secret does not have mode 0600');
        }
    }

    /**
     * @param resource $handle
     */
    private static function writeAll($handle, #[\SensitiveParameter] string $value): void
    {
        $total = strlen($value);
        $written = 0;
        while ($written < $total) {
            $chunk = $written === 0 ? $value : substr($value, $written);
            $bytes = @fwrite($handle, $chunk);
            if ($bytes === false || $bytes === 0) {
                throw new NexusException('nexus: could not write a file-type secret to its temporary file');
            }
            $written += $bytes;
        }

        if (@fflush($handle) === false) {
            throw new NexusException('nexus: could not flush a file-type secret to its temporary file');
        }
    }

    private function remove(string $key): void
    {
        $path = $this->paths[$key] ?? null;
        if ($path !== null) {
            @unlink($path); // nosemgrep: php.lang.security.unlink-use.unlink-use -- $paths only ever holds paths this store built itself
        }
        unset($this->paths[$key]);
    }

    /**
     * The private directory for this client, created on first use.
     */
    private function directoryPath(): string
    {
        if ($this->directory !== null) {
            return $this->directory;
        }

        $base = rtrim(sys_get_temp_dir(), '/');

        for ($attempt = 0; $attempt < 8; $attempt++) {
            $candidate = $base . '/nexus-' . bin2hex(random_bytes(16));
            if (@mkdir($candidate, 0o700) === true) {
                if (DIRECTORY_SEPARATOR === '/') {
                    @chmod($candidate, 0o700);
                    clearstatcache(true, $candidate);
                    $perms = @fileperms($candidate);
                    if ($perms === false || ($perms & 0o777) !== 0o700) {
                        @rmdir($candidate);

                        throw new NexusException(
                            'nexus: private temporary directory for file-type secrets does not have mode 0700',
                        );
                    }
                }
                $this->directory = $candidate;
                self::$pendingCleanup[$this->token] = $candidate;
                self::registerShutdownHook();

                return $candidate;
            }
        }

        throw new NexusException(
            'nexus: could not create a private temporary directory for file-type secrets in ' . $base,
        );
    }

    /**
     * Remove every entry (including dotfiles such as staged .tmp-* files) and the directory.
     */
    private static function removeDirectory(string $directory): void
    {
        $entries = @scandir($directory);
        if (is_array($entries)) {
            foreach ($entries as $entry) {
                if ($entry === '.' || $entry === '..') {
                    continue;
                }
                @unlink($directory . '/' . $entry); // nosemgrep: php.lang.security.unlink-use.unlink-use -- $directory is a private directory this store created
            }
        }
        @rmdir($directory);
    }

    /**
     * Remove leftover directories at process exit.
     */
    private static function registerShutdownHook(): void
    {
        if (self::$shutdownHookRegistered) {
            return;
        }
        self::$shutdownHookRegistered = true;

        register_shutdown_function(static function (): void {
            foreach (self::$pendingCleanup as $directory) {
                self::removeDirectory($directory);
            }
            self::$pendingCleanup = [];
        });
    }
}
