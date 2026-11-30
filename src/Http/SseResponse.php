<?php

declare(strict_types=1);

namespace WestyxNexus\Http;

/**
 * The outcome of one SSE connection attempt.
 *
 * A stream that was accepted and then ended (server restart, load balancer
 * recycling the connection, idle deadline) reports status 200 with an empty
 * error body: the caller reconnects. Any other status is the backend refusing
 * the stream, and $errorBody carries a bounded prefix of the payload so the
 * caller can tell a quarantine from ordinary rate limiting.
 */
final class SseResponse
{
    public function __construct(
        public readonly int $status,
        public readonly string $errorBody = '',
    ) {
    }
}
