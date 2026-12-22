<?php

declare(strict_types=1);

namespace WestyxNexus\Support;

use WestyxNexus\Http\CaBundleBuilder;
use WestyxNexus\NexusConfig;

/**
 * Resolves and validates ADR 0010 closed-network proxy and custom Root CA settings.
 *
 * @internal
 */
final class ClosedNetworkConfig
{
    private function __construct()
    {
    }

    /**
     * Resolve ADR 0010 closed-network proxy settings with strict per-field precedence.
     *
     * @return array{0: bool, 1: int, 2: ?string}
     */
    public static function resolveProxySettings(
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
        $resolvedClosedNetwork = $closedNetwork ?? self::readEnvBool(NexusConfig::CLOSED_NETWORK_ENV) ?? false;

        $envProxyRaw = getenv(NexusConfig::PROXY_URL_ENV);
        if ($envProxyRaw !== false) {
            self::assertNoControlChars($envProxyRaw, NexusConfig::PROXY_URL_ENV);
        }
        $rawEnvProxyUrl = $envProxyRaw === false ? null : self::normalizeOptionalString($envProxyRaw);
        if ($rawEnvProxyUrl !== null) {
            self::assertValidProxyUrl($rawEnvProxyUrl, NexusConfig::PROXY_URL_ENV);
        }

        $effectiveProxyUrl = $explicitProxyUrl ?? $rawEnvProxyUrl;
        if ($closedNetwork === false) {
            return [false, $resolvedPort, null];
        }

        if ($effectiveProxyUrl !== null) {
            return [$resolvedClosedNetwork, $resolvedPort, $effectiveProxyUrl];
        }

        return $resolvedClosedNetwork
            ? [true, $resolvedPort, 'http://127.0.0.1:' . $resolvedPort]
            : [false, $resolvedPort, null];
    }

    public static function resolveCaCertFile(?string $caCertFile): ?string
    {
        $explicit = self::normalizeOptionalString($caCertFile);
        if ($explicit !== null) {
            CaBundleBuilder::validatePemFile($explicit, 'caCertFile');

            return $explicit;
        }

        $fromEnv = self::readEnvString(NexusConfig::CA_CERT_ENV);
        if ($fromEnv === null) {
            return null;
        }

        CaBundleBuilder::validatePemFile($fromEnv, NexusConfig::CA_CERT_ENV);

        return $fromEnv;
    }

    public static function redactUrlUserinfo(#[\SensitiveParameter] ?string $url): ?string
    {
        if ($url === null) {
            return null;
        }
        $redacted = preg_replace('#^([A-Za-z][A-Za-z0-9+.-]*://)[^/]+@#', '$1(redacted)@', $url);

        return is_string($redacted) ? $redacted : '(redacted)';
    }

    /**
     * @param array<string, mixed> $parts
     */
    public static function assertNoUserinfo(#[\SensitiveParameter] string $url, string $scheme, array $parts, string $source): void
    {
        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new \InvalidArgumentException("nexus: {$source} must not contain embedded userinfo");
        }

        $authorityStart = strlen($scheme) + 3;
        $authorityEnd = strpos($url, '/', $authorityStart);
        $authority = $authorityEnd === false
            ? substr($url, $authorityStart)
            : substr($url, $authorityStart, $authorityEnd - $authorityStart);
        if (str_contains($authority, '@')) {
            throw new \InvalidArgumentException("nexus: {$source} must not contain embedded userinfo");
        }
    }

    private static function resolveProxyPort(?int $proxyPort): int
    {
        if ($proxyPort !== null) {
            self::assertValidProxyPort($proxyPort, 'proxyPort');

            return $proxyPort;
        }

        $env = self::readEnvString(NexusConfig::PROXY_PORT_ENV);
        if ($env === null) {
            return NexusConfig::DEFAULT_PROXY_PORT;
        }
        if (preg_match('/^-?\d+$/', $env) !== 1) {
            throw new \InvalidArgumentException(
                'nexus: ' . NexusConfig::PROXY_PORT_ENV . ' must be an integer between 1 and 65535',
            );
        }

        $parsed = (int) $env;
        self::assertValidProxyPort($parsed, NexusConfig::PROXY_PORT_ENV);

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

    private static function assertNoControlChars(#[\SensitiveParameter] ?string $value, string $source): void
    {
        if ($value !== null && preg_match('/[\x00-\x08\x0A-\x1F\x7F]/', $value) === 1) {
            throw new \InvalidArgumentException(
                "nexus: {$source} contains invalid characters",
            );
        }
    }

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
}
