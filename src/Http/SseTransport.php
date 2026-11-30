<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

/**
 * A transport able to deliver a response body incrementally.
 *
 * PSR-18 deliberately cannot express this. `ClientInterface::sendRequest()`
 * returns a complete `ResponseInterface`, and whether the implementation
 * buffers the body before returning is left to the implementation - there is no
 * standard way to ask for non-buffered delivery. A PSR-18 client that buffers
 * would block forever on an endless event stream, so the SSE path is served by
 * a dedicated transport rather than by the injected PSR-18 client.
 *
 * Everything else in the SDK - sync, token exchange, secret writes, A/B
 * evaluation - is plain request/response and goes through PSR-18.
 */
interface SseTransport
{
    /**
     * Whether this transport can run in the current PHP runtime.
     */
    public function isAvailable(): bool;

    /**
     * What to install to make this transport available. Shown to the user when
     * isAvailable() is false.
     */
    public function unavailableReason(): string;

    /**
     * Open the stream and deliver it line by line until it ends.
     *
     * Blocks. Returns when the server closes the stream, when no byte has
     * arrived for $idleTimeout seconds, or when $onLine aborts.
     *
     * @param array<string, string> $headers
     * @param callable(string): void $onLine     invoked once per complete line,
     *                                           without the line terminator
     * @param int                    $connectTimeout seconds allowed to establish the connection
     * @param int                    $idleTimeout    seconds allowed between bytes; reset by
     *                                               every byte received, keepalive comments included
     */
    public function stream(
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $connectTimeout,
        int $idleTimeout,
        callable $onLine,
    ): SseResponse;
}
