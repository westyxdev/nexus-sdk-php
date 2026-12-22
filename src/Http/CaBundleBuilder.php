<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

/**
 * Validates custom Root CA PEM files and merges them with the system CA bundle
 * into a content-hashed 0600 file inside a verified per-UID 0700 directory.
 */
final class CaBundleBuilder
{
    private const CERT_BLOCK_RE = '/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s';

    private const DIR_MODE = 0o700;

    private const FILE_MODE = 0o600;

    private const FALLBACK_SYSTEM_BUNDLES = [
        '/etc/ssl/certs/ca-certificates.crt',
        '/etc/pki/tls/certs/ca-bundle.crt',
        '/etc/ssl/ca-bundle.pem',
        '/etc/ssl/cert.pem',
    ];

    private function __construct()
    {
    }

    /**
     * Validate a PEM file and return its contents. Symlinks are permitted here
     * because Kubernetes ConfigMap/Secret mounts are symlinked.
     */
    public static function validatePemFile(string $path, string $source = 'caCertFile'): string
    {
        if ($path === '' || str_contains($path, "\0") || str_contains($path, '://')) {
            throw new \InvalidArgumentException("nexus: {$source} must be a valid local filesystem path");
        }

        if (!is_file($path) || !is_readable($path)) {
            throw new \InvalidArgumentException("nexus: {$source} does not exist or is not readable");
        }

        $contents = @file_get_contents($path);
        if (!is_string($contents) || trim($contents) === '') {
            throw new \InvalidArgumentException("nexus: {$source} is empty or could not be read");
        }

        $count = preg_match_all(self::CERT_BLOCK_RE, $contents, $matches);
        if ($count === false || $count < 1) {
            throw new \InvalidArgumentException("nexus: {$source} must contain at least one PEM certificate");
        }

        if (!\extension_loaded('openssl')) {
            throw new \InvalidArgumentException("nexus: ext-openssl is required to validate {$source}");
        }

        foreach ($matches[0] as $block) {
            $cert = @openssl_x509_read($block);
            if ($cert === false) {
                throw new \InvalidArgumentException("nexus: {$source} contains an invalid PEM X.509 certificate");
            }
        }

        return $contents;
    }

    /**
     * Build (or safely reuse) a merged CA bundle combining the default system
     * CA bundle with $caCertFile inside a verified per-UID 0700 directory.
     */
    public static function buildMergedBundle(
        string $caCertFile,
        ?string $baseTempDir = null,
        ?string $systemCaBundleOverride = null,
    ): string {
        if (!\function_exists('posix_geteuid')) {
            throw new \InvalidArgumentException(
                'nexus: ext-posix is required when caCertFile / WESTYX_CA_CERT is configured',
            );
        }

        $uid = posix_geteuid();
        $customPem = self::validatePemFile($caCertFile);
        $systemPem = self::readSystemCaBundle($systemCaBundleOverride);

        $merged = rtrim($systemPem, "\r\n") . "\n" . rtrim($customPem, "\r\n") . "\n";
        $hash = hash('sha256', $merged);

        $dir = self::ensurePrivateUidDirectory($baseTempDir ?? sys_get_temp_dir(), $uid);
        $target = $dir . '/ca-' . $hash . '.pem';

        if (self::pathExistsOrIsLink($target)) {
            self::assertSafeBundleFile($target, $uid, $hash);

            return $target;
        }

        self::writeBundleAtomically($dir, $target, $merged, $uid, $hash);

        return $target;
    }

    private static function readSystemCaBundle(?string $override): string
    {
        $candidates = $override !== null
            ? [$override]
            : self::discoverSystemCaBundleCandidates();

        foreach ($candidates as $candidate) {
            if ($candidate === '' || str_contains($candidate, "\0") || str_contains($candidate, '://')) {
                continue;
            }
            if (!is_file($candidate) || !is_readable($candidate)) {
                continue;
            }
            $contents = @file_get_contents($candidate);
            if (is_string($contents) && trim($contents) !== '') {
                return $contents;
            }
        }

        throw new \InvalidArgumentException(
            'nexus: could not locate a readable default system CA bundle to augment with caCertFile',
        );
    }

    /**
     * @return list<string>
     */
    private static function discoverSystemCaBundleCandidates(): array
    {
        $candidates = [];

        if (\extension_loaded('openssl')) {
            $locations = openssl_get_cert_locations();
            $iniCafile = $locations['ini_cafile'];
            if ($iniCafile !== '') {
                $candidates[] = $iniCafile;
            }

            $envName = $locations['default_cert_file_env'];
            if ($envName !== '') {
                $fromEnv = trim((string) getenv($envName));
                if ($fromEnv !== '') {
                    $candidates[] = $fromEnv;
                }
            }

            $defaultFile = $locations['default_cert_file'];
            if ($defaultFile !== '') {
                $candidates[] = $defaultFile;
            }
        }

        $curlCaInfo = ini_get('curl.cainfo');
        if (is_string($curlCaInfo) && $curlCaInfo !== '') {
            $candidates[] = $curlCaInfo;
        }

        foreach (self::FALLBACK_SYSTEM_BUNDLES as $fallback) {
            $candidates[] = $fallback;
        }

        return array_values(array_unique($candidates));
    }

    private static function ensurePrivateUidDirectory(string $baseTempDir, int $uid): string
    {
        $dir = rtrim($baseTempDir, '/') . '/westyx-nexus-ca-' . $uid;

        if (!self::pathExistsOrIsLink($dir)) {
            $created = @mkdir($dir, self::DIR_MODE);
            if ($created) {
                @chmod($dir, self::DIR_MODE);
            } elseif (!self::pathExistsOrIsLink($dir)) {
                throw new \InvalidArgumentException(
                    'nexus: could not create private CA bundle directory',
                );
            }
        }

        self::assertSafeDirectory($dir, $uid);

        return $dir;
    }

    private static function assertSafeDirectory(string $dir, int $uid): void
    {
        clearstatcache(true, $dir);
        $stat = @lstat($dir);
        if (!is_array($stat) || ($stat['mode'] & 0o170000) !== 0o040000) {
            throw new \InvalidArgumentException(
                'nexus: private CA bundle directory must be a real directory, not a symlink',
            );
        }

        if ($stat['uid'] !== $uid) {
            throw new \InvalidArgumentException(
                'nexus: private CA bundle directory is not owned by the current user',
            );
        }
        if (($stat['mode'] & 0o777) !== self::DIR_MODE) {
            throw new \InvalidArgumentException(
                'nexus: private CA bundle directory must have mode 0700',
            );
        }
    }

    private static function assertSafeBundleFile(string $path, int $uid, string $expectedHash): void
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if (!is_array($stat) || ($stat['mode'] & 0o170000) !== 0o100000) {
            throw new \InvalidArgumentException(
                'nexus: merged CA bundle path must be a regular file, not a symlink',
            );
        }

        if ($stat['uid'] !== $uid) {
            throw new \InvalidArgumentException(
                'nexus: merged CA bundle file is not owned by the current user',
            );
        }
        if (($stat['mode'] & 0o777) !== self::FILE_MODE) {
            throw new \InvalidArgumentException(
                'nexus: merged CA bundle file must have mode 0600',
            );
        }

        $actualHash = @hash_file('sha256', $path);
        if (!is_string($actualHash) || !hash_equals($expectedHash, $actualHash)) {
            throw new \InvalidArgumentException(
                'nexus: merged CA bundle file content hash mismatch',
            );
        }
    }

    private static function writeBundleAtomically(
        string $dir,
        string $target,
        string $merged,
        int $uid,
        string $hash,
    ): void {
        $tmp = $dir . '/.tmp-' . bin2hex(random_bytes(12));
        $handle = @fopen($tmp, 'xb');
        if ($handle === false) {
            throw new \InvalidArgumentException('nexus: could not stage merged CA bundle file');
        }

        $staged = false;

        try {
            if (@chmod($tmp, self::FILE_MODE) === false) {
                throw new \InvalidArgumentException('nexus: could not restrict merged CA bundle permissions');
            }
            self::writeAll($handle, $merged);
            $staged = true;
        } finally {
            fclose($handle);
            if (!$staged) {
                @unlink($tmp); // nosemgrep: php.lang.security.unlink-use.unlink-use -- $tmp is a random filename inside the verified per-UID 0700 CA directory
            }
        }

        if (@rename($tmp, $target) === false) {
            @unlink($tmp); // nosemgrep: php.lang.security.unlink-use.unlink-use -- $tmp is a random filename inside the verified per-UID 0700 CA directory

            if (self::pathExistsOrIsLink($target)) {
                self::assertSafeBundleFile($target, $uid, $hash);

                return;
            }

            throw new \InvalidArgumentException('nexus: could not move merged CA bundle into place');
        }

        self::assertSafeBundleFile($target, $uid, $hash);
    }

    /**
     * @param resource $handle
     */
    private static function writeAll($handle, string $data): void
    {
        $total = strlen($data);
        $written = 0;
        while ($written < $total) {
            $chunk = $written === 0 ? $data : substr($data, $written);
            $bytes = @fwrite($handle, $chunk);
            if ($bytes === false || $bytes === 0) {
                throw new \InvalidArgumentException('nexus: could not write merged CA bundle file');
            }
            $written += $bytes;
        }

        if (@fflush($handle) === false) {
            throw new \InvalidArgumentException('nexus: could not flush merged CA bundle file');
        }
    }

    private static function pathExistsOrIsLink(string $path): bool
    {
        clearstatcache(true, $path);

        return is_link($path) || file_exists($path);
    }
}
