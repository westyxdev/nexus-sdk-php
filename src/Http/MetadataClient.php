<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;

/**
 * Client for cloud instance-metadata endpoints (GCE metadata, EC2 IMDS, Azure IMDS).
 *
 * Enforces a short deadline, zero redirects, no HTTP(S)_PROXY inheritance, and
 * a hard body size cap on both the ext-curl path and the pure-PHP stream fallback.
 */
class MetadataClient
{
    /**
     * Cap on any metadata response body. Identity tokens are a few KiB of JWT;
     * this bounds a rogue or spoofed metadata responder.
     */
    public const READ_LIMIT = 65536;

    private const FORBIDDEN_CHARS_RE = '/[\r\n\0]/';

    public function __construct(
        ?ClientInterface $fallbackClient = null,
        ?RequestFactoryInterface $fallbackRequestFactory = null,
    ) {
        $_ = [$fallbackClient, $fallbackRequestFactory];
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: MetadataClient cannot be cloned');
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        return [];
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('nexus: MetadataClient cannot be unserialized');
    }

    /**
     * @param array<string, string> $headers
     *
     * @return array{0: int, 1: string}
     */
    public function request(
        string $method,
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $timeoutSeconds,
    ): array {
        [$status, $body] = $this->requestWithHeaders($method, $url, $headers, $timeoutSeconds);

        return [$status, $body];
    }

    /**
     * @param array<string, string> $headers
     *
     * @return array{0: int, 1: string, 2: array<string, string>}
     */
    public function requestWithHeaders(
        string $method,
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $timeoutSeconds,
    ): array {
        if (\extension_loaded('curl')) {
            return $this->curlRequest($method, $url, $headers, $timeoutSeconds);
        }

        return $this->streamRequest($method, $url, $headers, $timeoutSeconds);
    }

    /**
     * @param array<string, string> $headers
     *
     * @return array{0: int, 1: string, 2: array<string, string>}
     */
    private function curlRequest(
        string $method,
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $timeoutSeconds,
    ): array {
        $headerLines = ($url !== '' && $method !== '') ? self::prepareHeaders($method, $url, $headers) : null;
        $handle = $headerLines !== null ? curl_init() : false;
        if ($url === '' || $method === '' || $headerLines === null || $handle === false) {
            return [0, '', []];
        }

        $body = '';
        $exceeded = false;
        /** @var array<string, string> $responseHeaders */
        $responseHeaders = [];

        curl_setopt_array($handle, [
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_TIMEOUT => $timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => $timeoutSeconds,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_NOPROXY => '*',
            CURLOPT_PROTOCOLS_STR => 'http,https',
            CURLOPT_HEADERFUNCTION => static function ($_ch, string $line) use (&$responseHeaders): int {
                self::recordHeaderLine($line, $responseHeaders);

                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($_ch, string $chunk) use (&$body, &$exceeded): int {
                if (strlen($body) + strlen($chunk) > self::READ_LIMIT) {
                    $exceeded = true;

                    return -1;
                }
                $body .= $chunk;

                return strlen($chunk);
            },
        ]);

        $ok = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        unset($handle);

        return ($ok === false || $exceeded) ? [0, '', []] : [$status, $body, $responseHeaders];
    }

    /**
     * Pure-PHP fallback when ext-curl is absent: disables redirects and proxy
     * inheritance, enforces timeout, and bounds reads.
     *
     * @param array<string, string> $headers
     *
     * @return array{0: int, 1: string, 2: array<string, string>}
     */
    private function streamRequest(
        string $method,
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $timeoutSeconds,
    ): array {
        $headerLines = self::prepareHeaders($method, $url, $headers);
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if ($headerLines === null || ($scheme !== 'http' && $scheme !== 'https')) {
            return [0, '', []];
        }

        $context = stream_context_create([
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headerLines),
                'timeout' => max(1, $timeoutSeconds),
                'follow_location' => 0,
                'max_redirects' => 0,
                'proxy' => '',
                'request_fulluri' => false,
                'ignore_errors' => true,
            ],
        ]);

        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            return [0, '', []];
        }

        try {
            $meta = stream_get_meta_data($stream);
            $rawHeaders = is_array($meta['wrapper_data'] ?? null) ? $meta['wrapper_data'] : [];
            [$status, $responseHeaders] = self::parseStreamHeaders($rawHeaders);
            $body = self::readBoundedStream($stream);

            return $body === null ? [0, '', []] : [$status, $body, $responseHeaders];
        } finally {
            fclose($stream);
        }
    }

    /**
     * @param array<string, string> $headers
     *
     * @return list<string>|null
     */
    private static function prepareHeaders(string $method, string $url, #[\SensitiveParameter] array $headers): ?array
    {
        if ($url === '' || $method === '' || preg_match(self::FORBIDDEN_CHARS_RE, $method) === 1) {
            return null;
        }

        $lines = [];
        foreach ($headers as $name => $value) {
            if (preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+$/', $name) !== 1 || preg_match(self::FORBIDDEN_CHARS_RE, $value) === 1) {
                return null;
            }
            $lines[] = "{$name}: {$value}";
        }

        return $lines;
    }

    /**
     * @param array<mixed> $rawHeaders
     *
     * @return array{0: int, 1: array<string, string>}
     */
    private static function parseStreamHeaders(array $rawHeaders): array
    {
        $status = 0;
        /** @var array<string, string> $responseHeaders */
        $responseHeaders = [];

        foreach ($rawHeaders as $line) {
            if (!is_string($line)) {
                continue;
            }
            if (preg_match('#^HTTP/[\d.]+\s+(\d{3})#', $line, $m) === 1) {
                $status = (int) $m[1];
            } else {
                self::recordHeaderLine($line, $responseHeaders);
            }
        }

        return [$status, $responseHeaders];
    }

    /**
     * @param array<string, string> $responseHeaders
     */
    private static function recordHeaderLine(string $line, array &$responseHeaders): void
    {
        $colon = strpos($line, ':');
        if ($colon === false) {
            return;
        }
        $name = strtolower(trim(substr($line, 0, $colon)));
        if ($name !== '') {
            $responseHeaders[$name] = trim(substr($line, $colon + 1));
        }
    }

    /**
     * @param resource $stream
     */
    private static function readBoundedStream($stream): ?string
    {
        $body = '';
        while (!feof($stream)) {
            $chunk = fread($stream, 8192);
            if ($chunk === false || $chunk === '') {
                break;
            }
            if (strlen($body) + strlen($chunk) > self::READ_LIMIT) {
                return null;
            }
            $body .= $chunk;
        }

        return $body;
    }
}
