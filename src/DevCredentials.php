<?php

declare(strict_types=1);

namespace WestyxNexus;

use Psr\Log\LoggerInterface;
use WestyxNexus\Exceptions\NexusDeveloperCredentialsException;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Support\SafeLog;

/**
 * Developer WIF credentials: the WESTYX_DEV_TOKEN override, then the
 * dev-credentials.json file the Westyx CLI writes.
 *
 * The token is an already-issued Nexus session token - the CLI performed the
 * exchange - so it is used directly as the Bearer and never posted to
 * /v1/auth/token-exchange. No Keycloak refresh token is read or stored.
 */
final class DevCredentials
{
    public const TOKEN_ENV = 'WESTYX_DEV_TOKEN';

    private const FILE_NAME = 'dev-credentials.json';

    /** The only file version this reader understands. */
    private const SUPPORTED_VERSION = 1;

    /** Assumed lifetime of a WESTYX_DEV_TOKEN whose expiry cannot be read. */
    private const UNKNOWN_EXPIRY_WINDOW = 300;

    /** Cap on dev-credentials.json read from disk (1 MiB). */
    private const MAX_FILE_BYTES = 1_048_576;

    private const ERR_PREFIX = 'nexus: ';

    public function __construct(
        private readonly ?string $dir = null,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * Whether credentials exist for $baseUrl. Presence only: an expired entry
     * still counts, so resolution can report the expiry with the command that
     * renews it rather than auto-detection reporting "no provider found".
     */
    public function hasCredentialFor(string $baseUrl): bool
    {
        if (self::envToken() !== null) {
            return true;
        }

        try {
            return $this->matchingEntries($baseUrl) !== [];
        } catch (NexusException $e) {
            SafeLog::warning($this->logger, 'nexus: developer credentials could not be read', [
                'error' => $e->getMessage(),
            ]);

            return false;
        }
    }

    /**
     * The credential for $baseUrl.
     *
     * $usableFrom is the instant an entry must outlive: the client refreshes
     * pre-emptively, so an entry expiring inside that window would be installed
     * and then immediately re-read on the next request.
     *
     * @throws NexusDeveloperCredentialsException when every matching entry has expired
     * @throws NexusException                     when no entry matches or the file cannot be read
     */
    public function credentialFor(string $baseUrl, int $usableFrom): WifCredential
    {
        $envToken = self::envToken();
        if ($envToken !== null) {
            $expiry = self::jwtExpiry($envToken);
            if ($expiry !== null && $expiry <= $usableFrom) {
                throw new NexusDeveloperCredentialsException(sprintf(
                    'nexus: the session token in %s expires too soon to be refreshed against - '
                    . 'set it to a freshly issued token, or unset it to use the credentials '
                    . '`westyx dev setup` writes',
                    self::TOKEN_ENV,
                ));
            }

            return WifCredential::sessionToken(
                $envToken,
                $expiry ?? $usableFrom + self::UNKNOWN_EXPIRY_WINDOW,
            );
        }

        $entries = $this->matchingEntries($baseUrl);
        if ($entries === []) {
            throw new NexusException(sprintf(
                'nexus: no developer credentials for %s in %s - run: westyx dev setup',
                $baseUrl,
                $this->path() ?? self::FILE_NAME,
            ));
        }

        $live = array_values(array_filter(
            $entries,
            static fn (array $e): bool => $e['expires_at'] !== null && $e['expires_at'] > $usableFrom,
        ));
        if ($live === []) {
            $name = $entries[0]['service_name'];
            $safeService = preg_match('/^[A-Za-z0-9._-]+$/', $name) === 1 ? ' --service=' . $name : '';

            throw new NexusDeveloperCredentialsException(sprintf(
                'nexus: the developer credentials for %s have expired - run: westyx dev setup%s',
                $baseUrl,
                $safeService,
            ));
        }

        // The longest-lived matching entry, so a re-run of `westyx dev setup`
        // takes effect immediately even if the stale entry was not replaced.
        usort($live, static fn (array $a, array $b): int => $b['expires_at'] <=> $a['expires_at']);

        return WifCredential::sessionToken($live[0]['token'], $live[0]['expires_at']);
    }

    /** The credentials file path, or null when no config directory resolves. */
    public function path(): ?string
    {
        $dir = $this->dir ?? self::defaultDir();

        return $dir === null ? null : rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . self::FILE_NAME;
    }

    /**
     * The directory the Westyx CLI writes to: Go's os.UserConfigDir() plus
     * "westyx". Matching Go's rules exactly is what keeps the two in step -
     * including reading $HOME from the environment rather than the passwd
     * database, which is what Go does.
     */
    public static function defaultDir(): ?string
    {
        $join = static fn (string $base): string => rtrim($base, '/\\') . DIRECTORY_SEPARATOR . 'westyx';

        if (PHP_OS_FAMILY === 'Windows') {
            $appData = getenv('AppData');

            return is_string($appData) && $appData !== '' ? $join($appData) : null;
        }

        $home = getenv('HOME');

        if (PHP_OS_FAMILY === 'Darwin') {
            return is_string($home) && $home !== ''
                ? $join($home . '/Library/Application Support')
                : null;
        }

        // Go honours XDG_CONFIG_HOME only when it is absolute.
        $xdg = getenv('XDG_CONFIG_HOME');
        if (is_string($xdg) && str_starts_with($xdg, '/')) {
            return $join($xdg);
        }

        return is_string($home) && $home !== '' ? $join($home . '/.config') : null;
    }

    private static function envToken(): ?string
    {
        $token = getenv(self::TOKEN_ENV);

        return is_string($token) && trim($token) !== '' ? trim($token) : null;
    }

    /**
     * Entries whose endpoint matches, expiry ignored.
     *
     * @return list<array{service_name: string, token: string, expires_at: int|null}>
     */
    private function matchingEntries(string $baseUrl): array
    {
        $path = $this->path();
        if ($path === null || str_contains($path, "\0") || str_contains($path, '://') || !is_file($path)) {
            return [];
        }

        $this->warnOnLoosePermissions($path);

        $text = @file_get_contents($path, false, null, 0, self::MAX_FILE_BYTES + 1);
        if ($text === false) {
            return [];
        }
        if (strlen($text) > self::MAX_FILE_BYTES) {
            throw new NexusException(self::ERR_PREFIX . self::FILE_NAME . ' exceeded the ' . self::MAX_FILE_BYTES . ' byte limit');
        }

        try {
            $parsed = json_decode($text, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            // Never embed the file's contents - it holds a session token.
            // json_decode's message carries an offset only, so it is safe.
            throw new NexusException(self::ERR_PREFIX . self::FILE_NAME . ' could not be parsed: ' . $e->getMessage());
        }

        if (!is_array($parsed) || ($parsed['version'] ?? null) !== self::SUPPORTED_VERSION) {
            throw new NexusException(
                self::ERR_PREFIX . self::FILE_NAME . ' is not version ' . self::SUPPORTED_VERSION
                . ' - run: westyx dev setup',
            );
        }

        $credentials = is_array($parsed['credentials'] ?? null)
            ? $parsed['credentials']
            : [];

        $wanted = self::endpointKey($baseUrl);
        $matches = [];
        foreach ($credentials as $entry) {
            if (!is_array($entry) || !is_string($entry['endpoint'] ?? null)) {
                continue;
            }
            if (self::endpointKey($entry['endpoint']) !== $wanted) {
                continue;
            }
            $token = $entry['token'] ?? null;
            if (!is_string($token) || trim($token) === '') {
                continue;
            }
            $matches[] = [
                'service_name' => is_string($entry['service_name'] ?? null) ? $entry['service_name'] : '',
                'token' => trim($token),
                'expires_at' => self::toTimestamp($entry['expires_at'] ?? null),
            ];
        }

        return $matches;
    }

    /**
     * expires_at is an RFC 3339 string that keeps the writer's offset and may
     * carry fractional seconds. An unreadable expiry yields null and the entry
     * is treated as expired.
     *
     * `new \DateTimeImmutable()` rather than
     * `createFromFormat(\DateTimeInterface::RFC3339, ...)`: the latter returns
     * false on any fractional-second value, which would report "no developer
     * credential" while a valid one sits on disk.
     */
    private static function toTimestamp(mixed $raw): ?int
    {
        if (!is_string($raw) || trim($raw) === '') {
            return null;
        }

        try {
            return (new \DateTimeImmutable(trim($raw)))->getTimestamp();
        } catch (\Exception) {
            return null;
        }
    }

    /**
     * What identifies a Nexus service in the credentials file: the host, plus a
     * port only when it is not the scheme's default.
     *
     * `parse_url` normalises nothing - measured on php:8.3-cli, it preserves the
     * host's case and reports `port => 443` for an explicit `https://x:443` - so
     * both are normalised here. Neither the scheme nor the path identifies a
     * service: the same service is reached over http locally and https in
     * production, and a Nexus endpoint carries no path.
     */
    private static function endpointKey(string $url): string
    {
        $trimmed = trim($url);
        $parts = parse_url($trimmed);
        if (!is_array($parts) || !is_string($parts['host'] ?? null)) {
            return strtolower(rtrim($trimmed, '/'));
        }

        $scheme = strtolower(is_string($parts['scheme'] ?? null) ? $parts['scheme'] : 'https');
        $default = $scheme === 'http' ? 80 : 443;
        $port = is_int($parts['port'] ?? null) ? $parts['port'] : $default;

        return strtolower($parts['host']) . ':' . $port;
    }

    /**
     * Best-effort `exp` read from an unverified JWT, used only to schedule the
     * local refresh. No trust decision is made on it - the server is the
     * authority on whether the session is still valid.
     */
    private static function jwtExpiry(#[\SensitiveParameter] string $token): ?int
    {
        $segments = explode('.', $token);
        if (count($segments) !== 3) {
            return null;
        }
        $payload = base64_decode(strtr($segments[1], '-_', '+/'), true);
        if ($payload === false) {
            return null;
        }
        $claims = json_decode($payload, true);

        return is_array($claims) && is_int($claims['exp'] ?? null) ? $claims['exp'] : null;
    }

    /** The CLI writes 0600; anything looser is worth saying out loud. */
    private function warnOnLoosePermissions(string $path): void
    {
        if (DIRECTORY_SEPARATOR !== '/') {
            return;
        }
        $mode = @fileperms($path);
        if ($mode !== false && ($mode & 0o077) !== 0) {
            SafeLog::warning($this->logger, 'nexus: developer credentials file is readable beyond its owner', [
                'mode' => substr(sprintf('%o', $mode), -4),
            ]);
        }
    }
}
