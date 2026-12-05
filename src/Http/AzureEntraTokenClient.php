<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

use WestyxNexus\Exceptions\NexusException;

/**
 * Exchanges an AKS Workload Identity projected JWT at Entra ID's v2.0 token
 * endpoint for an Entra ID access token via OAuth 2.0 client_assertion.
 *
 * Enforces HTTPS-only authority hosts in production, zero redirects (so
 * client_assertion is never forwarded), no cookies, a 10 s timeout, a 64 KiB
 * response cap, and strict error redaction.
 */
class AzureEntraTokenClient
{
    public const API_AUDIENCE_PREFIX = 'api://';

    public const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    public const TIMEOUT_SECONDS = 10;

    public const READ_LIMIT = 65536;

    private const MAX_ID_LENGTH = 255;

    private const PRINTABLE_ASCII_RE = '/\A[\x21-\x7e]+\z/';

    private const TENANT_ID_RE = '/\A[A-Za-z0-9.-]+\z/';

    private const ENV_AUTHORITY_HOST = 'AZURE_AUTHORITY_HOST';

    private const ENV_CLIENT_ID = 'AZURE_CLIENT_ID';

    private const ENV_TENANT_ID = 'AZURE_TENANT_ID';

    private const ERR_PREFIX = 'nexus: ';

    private const ERR_INVALID = 'nexus: invalid ';

    private const ERR_NOT_SET = ' is not set';

    public function __construct(
        private readonly bool $forceStreamTransport = false,
    ) {
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: AzureEntraTokenClient cannot be cloned');
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        return [];
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('nexus: AzureEntraTokenClient cannot be unserialized');
    }

    /**
     * Reports whether $audience is a well-formed Entra ID Application ID URI
     * of the form api://<client-id> without whitespace, control characters,
     * query strings, or fragments.
     */
    public static function isValidApiAudience(string $audience): bool
    {
        $hasPrefix = str_starts_with($audience, self::API_AUDIENCE_PREFIX);
        $hasValidChars = preg_match(self::PRINTABLE_ASCII_RE, $audience) === 1
            && !str_contains($audience, '?')
            && !str_contains($audience, '#');

        if (!$hasPrefix || !$hasValidChars) {
            return false;
        }

        return rtrim(substr($audience, strlen(self::API_AUDIENCE_PREFIX)), '/') !== '';
    }

    public static function validateClientId(string $raw): string
    {
        $clientId = trim($raw);
        if ($clientId === '') {
            throw new NexusException(self::ERR_PREFIX . self::ENV_CLIENT_ID . self::ERR_NOT_SET);
        }
        if (strlen($clientId) > self::MAX_ID_LENGTH || preg_match(self::PRINTABLE_ASCII_RE, $clientId) !== 1) {
            throw new NexusException(self::ERR_INVALID . self::ENV_CLIENT_ID);
        }

        return $clientId;
    }

    public static function validateTenantId(string $raw): string
    {
        $tenantId = trim($raw);
        if ($tenantId === '') {
            throw new NexusException(self::ERR_PREFIX . self::ENV_TENANT_ID . self::ERR_NOT_SET);
        }
        if (
            strlen($tenantId) > self::MAX_ID_LENGTH
            || $tenantId[0] === '.'
            || str_ends_with($tenantId, '.')
            || str_contains($tenantId, '..')
            || preg_match(self::TENANT_ID_RE, $tenantId) !== 1
        ) {
            throw new NexusException(self::ERR_INVALID . self::ENV_TENANT_ID);
        }

        return $tenantId;
    }

    /**
     * Validates AZURE_AUTHORITY_HOST. HTTPS is required in production;
     * $allowLoopbackHttp is an internal test seam for local loopback servers.
     */
    public static function validateAuthorityHost(string $raw, bool $allowLoopbackHttp = false): string
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            throw new NexusException(self::ERR_PREFIX . self::ENV_AUTHORITY_HOST . self::ERR_NOT_SET);
        }
        if (preg_match(self::PRINTABLE_ASCII_RE, $trimmed) !== 1 || str_contains($trimmed, '\\')) {
            throw new NexusException(self::ERR_INVALID . self::ENV_AUTHORITY_HOST);
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            throw new NexusException(self::ERR_INVALID . self::ENV_AUTHORITY_HOST . ': it does not parse as a URL');
        }

        self::assertAuthorityUrlShape($trimmed, $parts);

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = (string) ($parts['host'] ?? '');
        $isHttps = $scheme === 'https';
        $isAllowedLoopback = $scheme === 'http' && $allowLoopbackHttp && self::isLoopbackHost($host);

        if (!$isHttps && !$isAllowedLoopback) {
            throw new NexusException(self::ERR_PREFIX . self::ENV_AUTHORITY_HOST . ' must use https');
        }

        $port = isset($parts['port']) ? ':' . $parts['port'] : '';

        return $scheme . '://' . $host . $port;
    }

    public static function validateOidcToken(#[\SensitiveParameter] string $raw): string
    {
        $token = trim($raw);
        if ($token === '') {
            throw new NexusException('nexus: the OIDC token is empty');
        }
        if (preg_match(self::PRINTABLE_ASCII_RE, $token) !== 1) {
            throw new NexusException('nexus: the OIDC token contains whitespace, a control character, or non-ASCII');
        }

        return $token;
    }

    /**
     * POSTs the projected JWT as client_assertion to Entra ID's v2.0 token
     * endpoint and returns the resulting access_token.
     */
    public function exchange(
        string $authorityHost,
        string $tenantId,
        string $clientId,
        string $audience,
        #[\SensitiveParameter]
        string $assertion,
    ): string {
        $endpoint = $authorityHost . '/' . $tenantId . '/oauth2/v2.0/token';
        $scope = rtrim($audience, '/') . '/.default';

        $formBody = http_build_query([
            'grant_type' => 'client_credentials',
            'client_id' => $clientId,
            'client_assertion_type' => self::CLIENT_ASSERTION_TYPE,
            'client_assertion' => $assertion,
            'scope' => $scope,
        ], '', '&');

        [$status, $body, $exceeded] = $this->postForm($endpoint, $formBody, self::TIMEOUT_SECONDS);

        if ($exceeded) {
            throw new NexusException(
                'nexus: Azure Entra ID token response exceeded the ' . self::READ_LIMIT . ' byte limit',
            );
        }
        if ($status === 0) {
            throw new NexusException('nexus: Azure Entra ID token exchange request failed');
        }
        if ($status >= 300 && $status < 400) {
            throw new NexusException(
                'nexus: Azure Entra ID token endpoint returned HTTP ' . $status . ' (redirects are refused)',
            );
        }
        if ($status !== 200) {
            throw new NexusException('nexus: Azure Entra ID token endpoint returned HTTP ' . $status);
        }

        $decoded = json_decode($body, true);
        if (!is_array($decoded)) {
            throw new NexusException('nexus: failed to decode Azure Entra ID token response');
        }

        $accessToken = is_string($decoded['access_token'] ?? null) ? trim($decoded['access_token']) : '';
        if ($accessToken === '') {
            throw new NexusException('nexus: Azure Entra ID returned an empty access_token');
        }

        return $accessToken;
    }

    /**
     * @return array{0: int, 1: string, 2: bool} [status, body, exceededLimit]
     */
    protected function postForm(
        string $url,
        #[\SensitiveParameter]
        string $formBody,
        int $timeoutSeconds,
    ): array {
        if (!$this->forceStreamTransport && \extension_loaded('curl')) {
            return $this->curlPost($url, $formBody, $timeoutSeconds);
        }

        return $this->streamPost($url, $formBody, $timeoutSeconds);
    }

    /**
     * @return array{0: int, 1: string, 2: bool}
     */
    private function curlPost(
        string $url,
        #[\SensitiveParameter]
        string $formBody,
        int $timeoutSeconds,
    ): array {
        $handle = $url !== '' ? curl_init() : false;
        if ($url === '' || $handle === false) {
            return [0, '', false];
        }

        $body = '';
        $exceeded = false;

        $options = [
            CURLOPT_URL => $url,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $formBody,
            CURLOPT_HTTPHEADER => [
                'Content-Type: application/x-www-form-urlencoded',
                'Accept: application/json',
            ],
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_TIMEOUT => $timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => $timeoutSeconds,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_WRITEFUNCTION => static function ($_ch, string $chunk) use (&$body, &$exceeded): int {
                if (strlen($body) + strlen($chunk) > self::READ_LIMIT) {
                    $exceeded = true;

                    return -1;
                }
                $body .= $chunk;

                return strlen($chunk);
            },
        ];

        if (\defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'http,https';
        } elseif (\defined('CURLOPT_PROTOCOLS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }

        curl_setopt_array($handle, $options);

        $ok = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        unset($handle);

        if ($exceeded) {
            return [0, '', true];
        }

        return $ok === false ? [0, '', false] : [$status, $body, false];
    }

    /**
     * Pure-PHP fallback when ext-curl is absent: disables redirects, enforces
     * timeout and TLS verification, and bounds reads to 64 KiB.
     *
     * @return array{0: int, 1: string, 2: bool}
     */
    private function streamPost(
        string $url,
        #[\SensitiveParameter]
        string $formBody,
        int $timeoutSeconds,
    ): array {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if ($scheme !== 'http' && $scheme !== 'https') {
            return [0, '', false];
        }

        $effectiveTimeout = max(1, $timeoutSeconds);
        $deadlineNs = hrtime(true) + ($effectiveTimeout * 1_000_000_000);

        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/x-www-form-urlencoded\r\nAccept: application/json",
                'content' => $formBody,
                'timeout' => $effectiveTimeout,
                'follow_location' => 0,
                'max_redirects' => 0,
                'ignore_errors' => true,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);

        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            return [0, '', false];
        }

        try {
            $meta = stream_get_meta_data($stream);
            $rawHeaders = is_array($meta['wrapper_data'] ?? null) ? $meta['wrapper_data'] : [];
            $status = self::parseStreamStatus($rawHeaders);
            [$body, $exceeded, $timedOut] = self::readBoundedStream($stream, $deadlineNs);

            if ($exceeded || $timedOut) {
                $result = [0, '', $exceeded];
            } else {
                $result = [$status, $body, false];
            }
        } finally {
            fclose($stream);
        }

        return $result;
    }

    /**
     * @param array<string, int|string> $parts
     */
    private static function assertAuthorityUrlShape(string $trimmed, array $parts): void
    {
        if (isset($parts['user']) || isset($parts['pass']) || str_contains($trimmed, '@')) {
            throw new NexusException(self::ERR_INVALID . self::ENV_AUTHORITY_HOST . ': credentials in the URL are not allowed');
        }
        if (isset($parts['query']) || str_contains($trimmed, '?')) {
            throw new NexusException(self::ERR_INVALID . self::ENV_AUTHORITY_HOST . ': a query string is not allowed');
        }
        if (isset($parts['fragment']) || str_contains($trimmed, '#')) {
            throw new NexusException(self::ERR_INVALID . self::ENV_AUTHORITY_HOST . ': a fragment is not allowed');
        }

        $host = is_string($parts['host'] ?? null) ? $parts['host'] : '';
        if ($host === '') {
            throw new NexusException(self::ERR_INVALID . self::ENV_AUTHORITY_HOST . ': missing host');
        }

        $path = is_string($parts['path'] ?? null) ? $parts['path'] : '';
        if ($path !== '' && $path !== '/') {
            throw new NexusException(self::ERR_INVALID . self::ENV_AUTHORITY_HOST . ': a path is not allowed');
        }
    }

    private static function isLoopbackHost(string $host): bool
    {
        $normalized = strtolower($host);
        if (str_starts_with($normalized, '[') && str_ends_with($normalized, ']')) {
            $normalized = substr($normalized, 1, -1);
        }

        if ($normalized === 'localhost') {
            return true;
        }

        if (filter_var($normalized, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return str_starts_with($normalized, '127.');
        }

        $isIpv6 = filter_var($normalized, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        $packed = $isIpv6 ? @inet_pton($normalized) : false;
        $loopback = $isIpv6 ? @inet_pton('::1') : false;

        return $packed !== false && $loopback !== false && $packed === $loopback;
    }

    /**
     * @param array<mixed> $rawHeaders
     */
    private static function parseStreamStatus(array $rawHeaders): int
    {
        $status = 0;
        foreach ($rawHeaders as $line) {
            if (is_string($line) && preg_match('#^HTTP/[\d.]+\s+(\d{3})#', $line, $m) === 1) {
                $status = (int) $m[1];
            }
        }

        return $status;
    }

    /**
     * @param resource $stream
     *
     * @return array{0: string, 1: bool, 2: bool} [body, exceededLimit, timedOut]
     */
    private static function readBoundedStream($stream, int $deadlineNs): array
    {
        $body = '';
        $exceeded = false;
        $timedOut = false;

        while (!feof($stream)) {
            $remainingUs = (int) (($deadlineNs - hrtime(true)) / 1_000);
            if ($remainingUs <= 0) {
                $timedOut = true;
                break;
            }
            stream_set_timeout($stream, intdiv($remainingUs, 1_000_000), $remainingUs % 1_000_000);

            $chunk = fread($stream, 8192);
            $meta = stream_get_meta_data($stream);
            if ($meta['timed_out'] === true) {
                $timedOut = true;
                break;
            }
            if ($chunk === false || $chunk === '') {
                break;
            }
            if (strlen($body) + strlen($chunk) > self::READ_LIMIT) {
                $exceeded = true;
                break;
            }
            $body .= $chunk;
        }

        return [$exceeded || $timedOut ? '' : $body, $exceeded, $timedOut];
    }
}
