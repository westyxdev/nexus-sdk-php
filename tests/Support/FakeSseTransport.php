<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Support;

use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Http\SseResponse;
use WestyxNexus\Http\SseTransport;

/**
 * A scripted SSE transport.
 *
 * Each queued episode is either a list of lines to deliver (followed by the
 * stream ending), a non-200 status, or a throwable to raise - which is how the
 * reconnect, quarantine and polling-fallback branches get exercised without a
 * network or a clock.
 */
final class FakeSseTransport implements SseTransport
{
    /** @var list<array{lines?: list<string>, status?: int, body?: string, throw?: \Throwable, uptime?: int}> */
    private array $episodes;

    /** Seconds the scripted connections have stayed up in total; a test's clock reads it. */
    public int $elapsed = 0;

    /** @var list<array{url: string, headers: array<string,string>, connect: int, idle: int}> */
    public array $calls = [];

    private bool $available;

    /**
     * @param list<array{lines?: list<string>, status?: int, body?: string, throw?: \Throwable, uptime?: int}> $episodes
     */
    public function __construct(array $episodes, bool $available = true)
    {
        $this->episodes = $episodes;
        $this->available = $available;
    }

    public function isAvailable(): bool
    {
        return $this->available;
    }

    public function unavailableReason(): string
    {
        return 'the fake transport was configured as unavailable';
    }

    /**
     * @throws StopStreaming when the script runs out, which is how a test ends
     *                       a loop that is designed never to return
     */
    public function stream(
        string $url,
        #[\SensitiveParameter]
        array $headers,
        int $connectTimeout,
        int $idleTimeout,
        callable $onLine,
    ): SseResponse {
        $this->calls[] = [
            'url' => $url,
            'headers' => $headers,
            'connect' => $connectTimeout,
            'idle' => $idleTimeout,
        ];

        $episode = array_shift($this->episodes);
        if ($episode === null) {
            // Nothing left to script: end the test loop deliberately rather
            // than spinning forever.
            throw new StopStreaming();
        }

        if (isset($episode['status']) && $episode['status'] !== 200) {
            return new SseResponse($episode['status'], $episode['body'] ?? '');
        }

        // Lines first, so an episode can connect and then break.
        foreach ($episode['lines'] ?? [] as $line) {
            $onLine($line);
        }
        $this->elapsed += $episode['uptime'] ?? 0;

        if (isset($episode['throw'])) {
            throw $episode['throw'];
        }

        return new SseResponse(200);
    }

    /**
     * Convenience: an episode that delivers one event and ends.
     *
     * @return array{lines: list<string>}
     */
    public static function event(string $name): array
    {
        return ['lines' => ["event: {$name}", 'data: {}', '']];
    }

    /**
     * Convenience: an episode that fails with a transport error.
     *
     * @return array{throw: \Throwable}
     */
    public static function transportError(string $message = 'connection reset'): array
    {
        return ['throw' => new NexusException("nexus: SSE transport error: {$message}")];
    }
}
