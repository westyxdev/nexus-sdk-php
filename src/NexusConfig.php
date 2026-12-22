<?php

declare(strict_types=1);

namespace WestyxNexus;

/**
 * Client configuration.
 *
 * Every option is resolved and validated here, at construction, and an invalid
 * one is rejected naming the option, the value, and - for the reconnect
 * schedule - the offending array index.
 */
final class NexusConfig
{
    /** The environment variable an empty $baseUrl falls back to. */
    public const SERVICE_ENDPOINT_ENV = 'WESTYX_SERVICE_ENDPOINT';

    /** Enables closed-network loopback proxy routing when unset explicitly. */
    public const CLOSED_NETWORK_ENV = 'WESTYX_CLOSED_NETWORK';

    /** Overrides the loopback proxy port (1..65535; default 24790). */
    public const PROXY_PORT_ENV = 'WESTYX_PROXY_PORT';

    /** Full http:// proxy URL override (no userinfo, path, query, or fragment). */
    public const PROXY_URL_ENV = 'WESTYX_PROXY_URL';

    /** Optional PEM Root CA file path augmenting default roots. */
    public const CA_CERT_ENV = 'WESTYX_CA_CERT';

    /** Default loopback HTTP CONNECT proxy port for wxnet-sidecar. */
    public const DEFAULT_PROXY_PORT = 24790;

    /** @var \WeakMap<self, string> not a property, so var_export finds nothing */
    private static \WeakMap $apiKeys;

    /** @var \WeakMap<self, ?string> keeps proxyUrl out of var_export */
    private static \WeakMap $proxyUrls;

    /**
     * @var int|int[]|null
     */
    public readonly int|array|null $sseReconnectCooldown;

    /** The service endpoint: the trimmed $baseUrl argument, or WESTYX_SERVICE_ENDPOINT when that is empty. */
    public readonly string $baseUrl;

    public readonly bool $closedNetwork;

    public readonly int $proxyPort;

    public readonly ?string $caCertFile;

    /**
     * @param string                        $baseUrl              full service endpoint URL, e.g. https://myapp.westyx.dev; empty reads WESTYX_SERVICE_ENDPOINT
     * @param string                        $apiKey               wxs_... (secret key) or wxp_... (public key); read it back with apiKey()
     * @param int                           $ttl                  in-memory cache TTL in seconds; 0 re-syncs on every read
     * @param \Psr\Log\LoggerInterface|null $logger               optional PSR-3 logger for SDK diagnostics
     * @param WifConfig|null                $wif                  optional Workload Identity Federation configuration
     * @param int|array<mixed>|null         $sseReconnectCooldown SSE reconnect schedule in minutes (int[]); a non-int element is rejected by the constructor
     * @param int                           $sseConnectTimeout    seconds allowed to establish an SSE connection
     * @param int                           $sseIdleTimeout       seconds allowed between bytes on a live SSE stream
     * @param bool                          $logSyncErrors        log a warning for each resource the server newly reports it did not deliver
     * @param bool|null                     $closedNetwork        route Nexus traffic via loopback HTTP CONNECT proxy; null reads WESTYX_CLOSED_NETWORK
     * @param int|null                      $proxyPort            loopback proxy port (1..65535); null reads WESTYX_PROXY_PORT or defaults to 24790
     * @param string|null                   $proxyUrl             explicit http:// proxy URL override; null reads WESTYX_PROXY_URL
     * @param string|null                   $caCertFile           custom Root CA PEM file path augmenting default roots; null reads WESTYX_CA_CERT
     */
    public function __construct(
        string $baseUrl = '',
        #[\SensitiveParameter]
        string $apiKey = '',
        public readonly int $ttl = 60,
        public readonly ?\Psr\Log\LoggerInterface $logger = null,
        public readonly ?WifConfig $wif = null,
        int|array|null $sseReconnectCooldown = null,
        public readonly int $sseConnectTimeout = 10,
        public readonly int $sseIdleTimeout = 60,
        public readonly bool $logSyncErrors = true,
        ?bool $closedNetwork = null,
        ?int $proxyPort = null,
        #[\SensitiveParameter]
        ?string $proxyUrl = null,
        ?string $caCertFile = null,
    ) {
        $this->baseUrl = self::resolveBaseUrl($baseUrl);

        if ($apiKey !== '' && (trim($apiKey) === '' || preg_match('/[\x00-\x1F\x7F]/', $apiKey) === 1)) {
            throw new \InvalidArgumentException(
                'nexus: apiKey must not be whitespace-only or contain control characters',
            );
        }

        if ($ttl < 0) {
            throw new \InvalidArgumentException(
                "nexus: ttl must be zero or greater (got {$ttl})",
            );
        }
        if ($sseConnectTimeout < 1) {
            throw new \InvalidArgumentException(
                "nexus: sseConnectTimeout must be at least 1 second (got {$sseConnectTimeout})",
            );
        }
        if ($sseIdleTimeout < 1) {
            throw new \InvalidArgumentException(
                "nexus: sseIdleTimeout must be at least 1 second (got {$sseIdleTimeout})",
            );
        }

        self::assertValidReconnectCooldown($sseReconnectCooldown);
        $this->sseReconnectCooldown = $sseReconnectCooldown;

        [$resolvedClosedNetwork, $resolvedProxyPort, $resolvedProxyUrl] = self::resolveProxySettings(
            $closedNetwork,
            $proxyPort,
            $proxyUrl,
        );
        if ($resolvedProxyUrl !== null && !str_starts_with(strtolower($this->baseUrl), 'https://')) {
            throw new \InvalidArgumentException(
                'nexus: proxy mode requires an https:// baseUrl',
            );
        }

        $this->closedNetwork = $resolvedClosedNetwork;
        $this->proxyPort = $resolvedProxyPort;
        $this->caCertFile = self::resolveCaCertFile($caCertFile);

        self::$apiKeys ??= new \WeakMap();
        self::$apiKeys[$this] = $apiKey;

        self::$proxyUrls ??= new \WeakMap();
        self::$proxyUrls[$this] = $resolvedProxyUrl;
    }

    /**
     * Validate the reconnect schedule, naming the offending index.
     *
     * @param int|array<mixed>|null $cooldown
     *
     * @phpstan-assert int|array<int>|null $cooldown
     */
    public static function assertValidReconnectCooldown(int|array|null $cooldown): void
    {
        if ($cooldown === null) {
            return;
        }

        if (is_int($cooldown)) {
            if ($cooldown < 1) {
                throw new \InvalidArgumentException(
                    "nexus: sseReconnectCooldown must be at least 1 minute (got {$cooldown})",
                );
            }

            return;
        }

        if ($cooldown === []) {
            throw new \InvalidArgumentException(
                'nexus: sseReconnectCooldown must not be an empty array - pass null for the default schedule',
            );
        }

        foreach ($cooldown as $index => $minutes) {
            if (!is_int($minutes)) {
                $type = get_debug_type($minutes);

                throw new \InvalidArgumentException(
                    "nexus: sseReconnectCooldown[{$index}] must be an int (got {$type})",
                );
            }
            if ($minutes < 1) {
                throw new \InvalidArgumentException(
                    "nexus: sseReconnectCooldown[{$index}] must be at least 1 minute (got {$minutes})",
                );
            }
        }
    }

    private static function resolveBaseUrl(string $field): string
    {
        $trimmed = trim($field);
        if ($trimmed !== '') {
            self::assertSecureBaseUrl($trimmed, 'baseUrl');

            return $trimmed;
        }

        $fromEnv = trim((string) getenv(self::SERVICE_ENDPOINT_ENV));
        if ($fromEnv === '') {
            throw new \InvalidArgumentException(
                'nexus: baseUrl is required - pass it to NexusConfig or set ' . self::SERVICE_ENDPOINT_ENV,
            );
        }
        self::assertSecureBaseUrl($fromEnv, self::SERVICE_ENDPOINT_ENV);

        return $fromEnv;
    }

    /**
     * Reject malformed, parser-confusing, or non-https base URLs.
     *
     * Plain http is tolerated only for loopback hosts (localhost, 127.0.0.0/8, ::1).
     * Rejects control characters, backslashes, embedded userinfo, query strings,
     * and fragments so parse_url() and HTTP clients cannot disagree on the host.
     */
    private static function assertSecureBaseUrl(string $baseUrl, string $source): void
    {
        if (preg_match('/[\x00-\x1F\x7F]/', $baseUrl) === 1 || str_contains($baseUrl, '\\')) {
            throw new \InvalidArgumentException(
                "nexus: {$source} contains invalid characters (control characters and backslashes are not allowed)",
            );
        }

        if (str_contains($baseUrl, '?') || str_contains($baseUrl, '#')) {
            throw new \InvalidArgumentException(
                "nexus: {$source} must not contain a query string or fragment",
            );
        }

        // On PHP 8.5+, additionally verify RFC 3986 syntax with the native URI parser.
        if (class_exists('Uri\\Rfc3986\\Uri')) {
            $parsedUri = \call_user_func(['Uri\\Rfc3986\\Uri', 'parse'], $baseUrl);
            if ($parsedUri === null) {
                throw new \InvalidArgumentException("nexus: {$source} is not a valid RFC 3986 URL");
            }
        }

        $parts = parse_url($baseUrl);
        if (!is_array($parts)) {
            throw new \InvalidArgumentException("nexus: {$source} is not a valid URL");
        }

        $scheme = strtolower(is_string($parts['scheme'] ?? null) ? $parts['scheme'] : '');
        $host = strtolower(is_string($parts['host'] ?? null) ? $parts['host'] : '');
        self::assertNoUserinfo($baseUrl, $scheme, $parts, $source);

        if ($scheme !== '' && $host === '') {
            throw new \InvalidArgumentException("nexus: {$source} has no host (got \"{$baseUrl}\")");
        }

        if ($scheme === 'https' || ($scheme === 'http' && self::isLoopbackHost($host))) {
            return;
        }

        throw new \InvalidArgumentException(
            "nexus: {$source} must use https (got \"{$baseUrl}\") - plain http is allowed only for localhost/loopback",
        );
    }

    /**
     * @param array<string, mixed> $parts
     */
    private static function assertNoUserinfo(string $baseUrl, string $scheme, array $parts, string $source): void
    {
        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new \InvalidArgumentException("nexus: {$source} must not contain embedded userinfo");
        }

        $authorityStart = strlen($scheme) + 3;
        $authorityEnd = strpos($baseUrl, '/', $authorityStart);
        $authority = $authorityEnd === false
            ? substr($baseUrl, $authorityStart)
            : substr($baseUrl, $authorityStart, $authorityEnd - $authorityStart);
        if (str_contains($authority, '@')) {
            throw new \InvalidArgumentException("nexus: {$source} must not contain embedded userinfo");
        }
    }

    /** Whether $host names the local machine - the only plain-http exemption. */
    private static function isLoopbackHost(string $host): bool
    {
        $host = strtolower(trim($host, '[]'));
        if ($host === 'localhost') {
            return true;
        }
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if ($host === '::1') {
                return true;
            }

            // 127.0.0.0/8 loopback range.
            return str_starts_with($host, '127.');
        }

        return false;
    }

    /**
     * Resolve ADR 0010 closed-network proxy settings with strict per-field precedence.
     *
     * @return array{0: bool, 1: int, 2: ?string}
     */
    private static function resolveProxySettings(
        ?bool $closedNetwork,
        ?int $proxyPort,
        #[\SensitiveParameter]
        ?string $proxyUrl,
    ): array {
        self::assertNoControlChars($proxyUrl, 'proxyUrl');
        $explicitProxyUrl = self::normalizeOptionalString($proxyUrl);
        if ($explicitProxyUrl !== null) {
            self::assertValidProxyUrl($explicitProxyUrl, 'proxyUrl');
        }

        if ($closedNetwork === false && $explicitProxyUrl !== null) {
            throw new \InvalidArgumentException(
                'nexus: proxyUrl cannot be set when closedNetwork is explicitly false',
            );
        }

        $resolvedPort = self::resolveProxyPort($proxyPort);
        $resolvedClosedNetwork = $closedNetwork ?? self::readEnvBool(self::CLOSED_NETWORK_ENV) ?? false;

        $envProxyRaw = getenv(self::PROXY_URL_ENV);
        if ($envProxyRaw !== false) {
            self::assertNoControlChars($envProxyRaw, self::PROXY_URL_ENV);
        }
        $rawEnvProxyUrl = $envProxyRaw === false ? null : self::normalizeOptionalString($envProxyRaw);
        if ($rawEnvProxyUrl !== null) {
            self::assertValidProxyUrl($rawEnvProxyUrl, self::PROXY_URL_ENV);
        }

        if ($closedNetwork === false) {
            return [false, $resolvedPort, null];
        }

        $effectiveProxyUrl = $explicitProxyUrl ?? $rawEnvProxyUrl;
        if ($effectiveProxyUrl !== null) {
            return [$resolvedClosedNetwork, $resolvedPort, $effectiveProxyUrl];
        }

        if ($resolvedClosedNetwork) {
            return [true, $resolvedPort, 'http://127.0.0.1:' . $resolvedPort];
        }

        return [false, $resolvedPort, null];
    }

    private static function assertNoControlChars(#[\SensitiveParameter] ?string $value, string $source): void
    {
        if ($value !== null && preg_match('/[\x00-\x08\x0A-\x1F\x7F]/', $value) === 1) {
            throw new \InvalidArgumentException(
                "nexus: {$source} contains invalid characters",
            );
        }
    }

    private static function resolveProxyPort(?int $proxyPort): int
    {
        if ($proxyPort !== null) {
            self::assertValidProxyPort($proxyPort, 'proxyPort');

            return $proxyPort;
        }

        $env = self::readEnvString(self::PROXY_PORT_ENV);
        if ($env === null) {
            return self::DEFAULT_PROXY_PORT;
        }
        if (preg_match('/^-?\d+$/', $env) !== 1) {
            throw new \InvalidArgumentException(
                'nexus: ' . self::PROXY_PORT_ENV . ' must be an integer between 1 and 65535',
            );
        }

        $parsed = (int) $env;
        self::assertValidProxyPort($parsed, self::PROXY_PORT_ENV);

        return $parsed;
    }

    private static function assertValidProxyPort(int $port, string $source): void
    {
        if ($port < 1 || $port > 65535) {
            throw new \InvalidArgumentException(
                "nexus: {$source} must be between 1 and 65535 (got {$port})",
            );
        }
    }

    /**
     * Validate an explicit proxy URL strictly without echoing its raw value or userinfo.
     */
    private static function assertValidProxyUrl(#[\SensitiveParameter] string $proxyUrl, string $source): void
    {
        if (preg_match('/[\x00-\x20\x7F]/', $proxyUrl) === 1 || str_contains($proxyUrl, '\\')) {
            throw new \InvalidArgumentException(
                "nexus: {$source} contains invalid characters",
            );
        }

        if (str_contains($proxyUrl, '?') || str_contains($proxyUrl, '#')) {
            throw new \InvalidArgumentException(
                "nexus: {$source} must not contain a query string or fragment",
            );
        }

        $parts = parse_url($proxyUrl);
        if (!is_array($parts)) {
            throw new \InvalidArgumentException("nexus: {$source} is not a valid URL");
        }

        $scheme = strtolower(is_string($parts['scheme'] ?? null) ? $parts['scheme'] : '');
        if ($scheme !== 'http') {
            throw new \InvalidArgumentException("nexus: {$source} must use the http:// scheme");
        }

        self::assertNoUserinfo($proxyUrl, $scheme, $parts, $source);

        $host = is_string($parts['host'] ?? null) ? $parts['host'] : '';
        if ($host === '') {
            throw new \InvalidArgumentException("nexus: {$source} must include a non-empty host");
        }

        if (isset($parts['port'])) {
            self::assertValidProxyPort((int) $parts['port'], $source);
        }

        $path = is_string($parts['path'] ?? null) ? $parts['path'] : '';
        if ($path !== '' && $path !== '/') {
            throw new \InvalidArgumentException("nexus: {$source} must not contain a path");
        }
    }

    private static function resolveCaCertFile(?string $caCertFile): ?string
    {
        $explicit = self::normalizeOptionalString($caCertFile);
        if ($explicit !== null) {
            Http\CaBundleBuilder::validatePemFile($explicit, 'caCertFile');

            return $explicit;
        }

        $fromEnv = self::readEnvString(self::CA_CERT_ENV);
        if ($fromEnv === null) {
            return null;
        }

        Http\CaBundleBuilder::validatePemFile($fromEnv, self::CA_CERT_ENV);

        return $fromEnv;
    }

    private static function normalizeOptionalString(#[\SensitiveParameter] ?string $value): ?string
    {
        if ($value === null) {
            return null;
        }
        $trimmed = trim($value);

        return $trimmed === '' ? null : $trimmed;
    }

    private static function readEnvString(string $name): ?string
    {
        $value = getenv($name);
        if ($value === false) {
            return null;
        }

        return self::normalizeOptionalString($value);
    }

    private static function readEnvBool(string $name): ?bool
    {
        $value = self::readEnvString($name);
        if ($value === null) {
            return null;
        }

        $parsed = filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($parsed === null) {
            throw new \InvalidArgumentException("nexus: {$name} must be a boolean");
        }

        return $parsed;
    }

    /** @internal */
    public static function redactUrlUserinfo(#[\SensitiveParameter] ?string $url): ?string
    {
        if ($url === null) {
            return null;
        }
        $redacted = preg_replace('#^([A-Za-z][A-Za-z0-9+.-]*://)[^/]+@#', '$1(redacted)@', $url);

        return is_string($redacted) ? $redacted : '(redacted)';
    }

    public function apiKey(): string
    {
        return self::$apiKeys[$this];
    }

    public function proxyUrl(): ?string
    {
        return self::$proxyUrls[$this];
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: NexusConfig cannot be cloned');
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'baseUrl' => $this->baseUrl,
            'apiKey' => $this->apiKey() === '' ? '(unset)' : '(redacted)',
            'ttl' => $this->ttl,
            'wif' => $this->wif?->provider->value,
            'sseConnectTimeout' => $this->sseConnectTimeout,
            'sseIdleTimeout' => $this->sseIdleTimeout,
            'logSyncErrors' => $this->logSyncErrors,
            'closedNetwork' => $this->closedNetwork,
            'proxyPort' => $this->proxyPort,
            'proxyUrl' => self::redactUrlUserinfo($this->proxyUrl()),
            'caCertFile' => $this->caCertFile,
        ];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        return $this->__debugInfo();
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('nexus: NexusConfig cannot be unserialized');
    }
}
