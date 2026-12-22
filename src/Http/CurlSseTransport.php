<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Support\SdkVersion;

/**
 * SSE transport built directly on ext-curl.
 */
final class CurlSseTransport implements SseTransport
{
    /** Cap on one SSE line. A larger line means the peer is not speaking SSE. */
    private const LINE_BUFFER_LIMIT = 65536;

    /** Cap on a non-200 body kept for diagnostics. */
    private const ERROR_BODY_LIMIT = 4096;

    /** @var \WeakMap<self, ?string> keeps proxyUrl out of var_export */
    private static \WeakMap $proxyUrls;

    public function __construct(
        #[\SensitiveParameter]
        ?string $proxyUrl = null,
        private readonly ?string $caFile = null,
    ) {
        self::$proxyUrls ??= new \WeakMap();
        self::$proxyUrls[$this] = $proxyUrl;
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: CurlSseTransport cannot be cloned');
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [
            'proxyUrl' => \WestyxNexus\NexusConfig::redactUrlUserinfo(self::$proxyUrls[$this]),
            'caFile' => $this->caFile,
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
        throw new \LogicException('nexus: CurlSseTransport cannot be unserialized');
    }

    public function isAvailable(): bool
    {
        return \extension_loaded('curl');
    }

    public function unavailableReason(): string
    {
        return 'the PHP curl extension (ext-curl) is not loaded';
    }

    public function stream(
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $connectTimeout,
        int $idleTimeout,
        callable $onLine,
    ): SseResponse {
        if ($url === '') {
            throw new NexusException('nexus: the SSE stream URL is empty');
        }

        $headerLines = self::buildHeaderLines($headers);

        $handle = curl_init();
        if ($handle === false) {
            throw new NexusException('nexus: could not initialise the SSE connection');
        }

        $status = 0;
        $buffer = '';
        $errorBody = '';
        $errorBodyTruncated = false;
        $failure = null;
        $firstChunk = true;
        $pendingCr = false;

        $options = [
            CURLOPT_URL => $url,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_TIMEOUT => 0,
            CURLOPT_CONNECTTIMEOUT => $connectTimeout,
            CURLOPT_LOW_SPEED_LIMIT => 1,
            CURLOPT_LOW_SPEED_TIME => $idleTimeout,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS_STR => 'http,https',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
            CURLOPT_HEADERFUNCTION => static function ($_ch, string $line) use (&$status): int {
                $status = self::parseStatusLine($line, $status);

                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($_ch, string $chunk) use (
                &$status,
                &$buffer,
                &$errorBody,
                &$errorBodyTruncated,
                &$failure,
                &$firstChunk,
                &$pendingCr,
                $onLine,
            ): int {
                if ($status !== 200) {
                    return self::collectErrorChunk($chunk, $errorBody, $errorBodyTruncated);
                }

                return self::consumeEventChunk($chunk, $buffer, $firstChunk, $pendingCr, $failure, $onLine);
            },
        ];

        $proxyUrl = self::$proxyUrls[$this];
        if ($proxyUrl !== null) {
            curl_setopt($handle, CURLOPT_PROXY, $proxyUrl);
            // @phpstan-ignore argument.type (PHPStan stub over-restricts CURLOPT_NOPROXY to non-empty-string; '' disables env NO_PROXY)
            curl_setopt($handle, CURLOPT_NOPROXY, '');
            curl_setopt($handle, CURLOPT_HTTPPROXYTUNNEL, true);
            if (\defined('CURLOPT_SUPPRESS_CONNECT_HEADERS')) {
                curl_setopt($handle, CURLOPT_SUPPRESS_CONNECT_HEADERS, true);
            }
        }
        if ($this->caFile !== null && $this->caFile !== '') {
            curl_setopt($handle, CURLOPT_CAINFO, $this->caFile);
        }

        curl_setopt_array($handle, $options);

        $ok = curl_exec($handle);
        $errno = curl_errno($handle);
        $curlStatus = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        unset($handle);

        if ($curlStatus > 0) {
            $status = $curlStatus;
        }
        if ($failure !== null) {
            throw $failure;
        }
        if (!$errorBodyTruncated && $ok === false && !self::isExpectedStreamEnd($errno, $status)) {
            throw new NexusException("nexus: SSE transport error (cURL error {$errno})");
        }

        return new SseResponse($status, $errorBody);
    }

    /**
     * @param array<string, string> $headers
     *
     * @return list<string>
     */
    private static function buildHeaderLines(#[\SensitiveParameter] array $headers): array
    {
        $headerLines = [];
        $hasSdkHeader = false;
        foreach ($headers as $name => $value) {
            self::assertValidHeader($name, $value);
            if (strtolower($name) === 'x-nexus-sdk') {
                $hasSdkHeader = true;
            }
            $headerLines[] = "{$name}: {$value}";
        }
        if (!$hasSdkHeader) {
            $headerLines[] = 'X-Nexus-SDK: ' . SdkVersion::headerValue();
        }
        $headerLines[] = 'Accept: text/event-stream';
        $headerLines[] = 'Cache-Control: no-cache';

        return $headerLines;
    }

    private static function parseStatusLine(string $line, int $currentStatus): int
    {
        if (preg_match('#^HTTP/[\d.]+\s+(\d{3})(?:\s+(.*))?$#i', trim($line), $m) === 1) {
            $code = (int) $m[1];
            $reason = $m[2] ?? '';
            // Ignore HTTPS proxy tunnel establishment status lines.
            if (!($code === 200 && stripos($reason, 'Connection established') !== false)) {
                return $code;
            }
        }

        return $currentStatus;
    }

    private static function collectErrorChunk(string $chunk, string &$errorBody, bool &$truncated): int
    {
        $remaining = self::ERROR_BODY_LIMIT - strlen($errorBody);
        if ($remaining > 0) {
            $errorBody .= substr($chunk, 0, $remaining);
        }
        if (strlen($errorBody) >= self::ERROR_BODY_LIMIT) {
            $truncated = true;

            return -1;
        }

        return strlen($chunk);
    }

    /**
     * @param callable(string): void $onLine
     */
    private static function consumeEventChunk(
        string $chunk,
        string &$buffer,
        bool &$firstChunk,
        bool &$pendingCr,
        ?\Throwable &$failure,
        callable $onLine,
    ): int {
        $length = strlen($chunk);

        if ($firstChunk) {
            $firstChunk = false;
            if (str_starts_with($chunk, "\xEF\xBB\xBF")) {
                $chunk = substr($chunk, 3);
            }
        }
        if ($pendingCr) {
            $pendingCr = false;
            if (str_starts_with($chunk, "\n")) {
                $chunk = substr($chunk, 1);
            }
        }

        $offset = 0;
        $chunkLen = strlen($chunk);

        while ($offset < $chunkLen) {
            $span = strcspn($chunk, "\r\n", $offset);
            if (strlen($buffer) + $span > self::LINE_BUFFER_LIMIT) {
                $failure = new NexusException(
                    'nexus: SSE line buffer exceeded ' . self::LINE_BUFFER_LIMIT . ' bytes - reconnecting',
                );

                return -1;
            }

            $segment = substr($chunk, $offset, $span);
            $offset += $span;

            if ($offset >= $chunkLen) {
                $buffer .= $segment;
                break;
            }

            $line = $buffer . $segment;
            $buffer = '';
            $offset = self::advancePastNewline($chunk, $offset, $chunkLen, $pendingCr);

            try {
                $onLine($line);
            } catch (\Throwable $e) {
                $failure = $e;

                return -1;
            }
        }

        return $length;
    }

    private static function advancePastNewline(string $chunk, int $offset, int $chunkLen, bool &$pendingCr): int
    {
        if ($chunk[$offset] === "\r") {
            ++$offset;
            if ($offset < $chunkLen) {
                if ($chunk[$offset] === "\n") {
                    ++$offset;
                }
            } else {
                $pendingCr = true;
            }

            return $offset;
        }

        return $offset + 1;
    }

    private static function assertValidHeader(string $name, #[\SensitiveParameter] string $value): void
    {
        if (preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+$/', $name) !== 1) {
            throw new NexusException('nexus: invalid SSE request header name');
        }
        if (preg_match('/[\r\n\0]/', $value) === 1) {
            throw new NexusException('nexus: invalid SSE request header value');
        }
    }

    /**
     * Distinguish "the stream ended, reconnect" from a genuine transport fault.
     */
    private static function isExpectedStreamEnd(int $errno, int $status): bool
    {
        if ($status === 0) {
            return false;
        }

        return in_array($errno, [CURLE_OPERATION_TIMEOUTED, CURLE_PARTIAL_FILE], true);
    }
}
