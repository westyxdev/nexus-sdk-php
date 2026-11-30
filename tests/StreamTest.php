<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\Exceptions\NexusBillingException;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Exceptions\NexusUnauthorizedException;
use WestyxNexus\Http\CurlSseTransport;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\CapturingLogger;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\FakeSseTransport;
use WestyxNexus\Tests\Support\StopStreaming;

/**
 * The live-update stream.
 *
 * connectStream() is the main loop of a long-running process: it blocks, it
 * reconnects, and it does not return. Everything below drives it through a
 * scripted transport and a recording sleeper, so the reconnect schedule, the
 * polling fallback, and the failure classification are observed rather than
 * reasoned about.
 */
class StreamTest extends ClientTestCase
{
    /**
     * @param list<array{lines?: list<string>, status?: int, body?: string, throw?: \Throwable}> $episodes scripted SSE episodes
     * @param list<mixed>          $httpResponses responses for sync/token calls
     * @param array<int, int>|null $sleeps      receives the recorded sleep durations
     *
     * @return array{0: NexusClient, 1: FakeSseTransport}
     */
    private function streamingClient(
        array $episodes,
        array $httpResponses = [],
        ?array &$sleeps = null,
        ?NexusConfig $config = null,
        ?FakeSseTransport $transport = null,
    ): array {
        $transport ??= new FakeSseTransport($episodes);
        $responses = array_merge([$this->jsonResponse(200, $this->syncBody())], $httpResponses);

        $client = NexusClient::create(
            $config ?? new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 60),
            $this->mockHttp($responses),
            null,
            null,
            $transport,
        );

        if ($sleeps !== null) {
            $this->captureSleeps($client, $sleeps);
        }

        return [$client, $transport];
    }

    /** Run connectStream() until the scripted transport stops it. */
    private function runStream(NexusClient $client, int $maxErrors = 3): void
    {
        try {
            $client->connectStream($maxErrors);
        } catch (\Throwable $e) {
            // The script ran out, which is the only way to leave a loop that is
            // designed never to return.
            $this->assertInstanceOf(StopStreaming::class, $e);

            return;
        }

        $this->fail('connectStream() must not return on its own');
    }

    // ── Deadlines ─────────────────────────────────────────────────────────────

    /**
     * A stream with no liveness deadline reads as healthy forever once a load
     * balancer has quietly reaped the connection, and a stream with no connect
     * deadline hangs on a black-holed address. Both are configured, and both
     * reach the transport.
     */
    public function testBothDeadlinesReachTheTransport(): void
    {
        $config = new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: 'wxs_test',
            ttl: 60,
            sseConnectTimeout: 7,
            sseIdleTimeout: 23,
        );

        [$client, $transport] = $this->streamingClient([FakeSseTransport::event('resync')], [
            $this->jsonResponse(200, $this->syncBody()),
        ], config: $config);

        $this->runStream($client);

        $this->assertSame(7, $transport->calls[0]['connect']);
        $this->assertSame(23, $transport->calls[0]['idle']);
    }

    public function testTheDefaultDeadlinesAreFinite(): void
    {
        [$client, $transport] = $this->streamingClient([['lines' => []]]);
        $this->runStream($client);

        $this->assertGreaterThan(0, $transport->calls[0]['connect']);
        $this->assertGreaterThan(0, $transport->calls[0]['idle']);
    }

    public function testTheStreamCarriesTheAuthHeaderAndTheRightUrl(): void
    {
        [$client, $transport] = $this->streamingClient([['lines' => []]]);
        $this->runStream($client);

        $this->assertSame('https://test.westyx.dev/v1/stream', $transport->calls[0]['url']);
        $this->assertSame('wxs_test', $transport->calls[0]['headers']['X-Nexus-API-Key']);
        $this->assertMatchesRegularExpression('#^php/\d+\.\d+\.\d+#', $transport->calls[0]['headers']['X-Nexus-SDK'] ?? '');
    }

    // ── Event dispatch ────────────────────────────────────────────────────────

    public function testAKnownEventTriggersASync(): void
    {
        $logger = new CapturingLogger();
        $config = new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: 'wxs_test',
            ttl: 60,
            logger: $logger,
        );

        [$client] = $this->streamingClient(
            [FakeSseTransport::event('flag.toggled')],
            [$this->jsonResponse(200, $this->syncBody())],
            config: $config,
        );
        $this->runStream($client);

        $this->assertContains('nexus: SSE event received', $logger->messagesAt('debug'));
    }

    /**
     * An unrecognised event name must not trigger a sync - otherwise anything
     * the server ever adds becomes an unplanned request per occurrence. No
     * extra HTTP response is queued here, so a sync would fail the test.
     */
    public function testAnUnknownEventIsIgnored(): void
    {
        [$client] = $this->streamingClient([FakeSseTransport::event('something.new')]);
        $this->runStream($client);
    }

    public function testKeepalivesAndIdLinesAreIgnored(): void
    {
        [$client] = $this->streamingClient([
            ['lines' => [': keepalive', 'id: 17', 'retry: 3000', '']],
        ]);
        $this->runStream($client);
    }

    /**
     * The SSE specification dispatches at the blank line that ends an event
     * block, not per data line - so a payload spanning several lines is one
     * event, not one per line. Only a single sync response is queued here; a
     * second dispatch would exhaust the mock.
     */
    public function testAMultiLineDataPayloadDispatchesExactlyOnce(): void
    {
        [$client] = $this->streamingClient(
            [['lines' => ['event: resync', 'data: {"part":1,', 'data: "part2":2}', '']]],
            [$this->jsonResponse(200, $this->syncBody())],
        );
        $this->runStream($client);
    }

    /**
     * An event block with no data line is not an event.
     */
    public function testAnEventHeaderWithoutDataDispatchesNothing(): void
    {
        [$client] = $this->streamingClient([['lines' => ['event: resync', '']]]);
        $this->runStream($client);
    }

    // ── Failure classification ────────────────────────────────────────────────

    public function testRejectedCredentialsEndTheStream(): void
    {
        [$client] = $this->streamingClient([['status' => 401]]);

        $this->expectException(NexusUnauthorizedException::class);
        $client->connectStream();
    }

    public function testASuspendedAccountEndsTheStream(): void
    {
        [$client] = $this->streamingClient([['status' => 402]]);

        $this->expectException(NexusBillingException::class);
        $client->connectStream();
    }

    public function testAQuarantineIsWaitedOutWithoutCountingAsAnError(): void
    {
        $sleeps = [];
        $body = json_encode([
            'error' => 'quarantined',
            'reason' => 'bulk_delete',
            'expires_at' => gmdate('c', time() + 120),
        ]);

        [$client] = $this->streamingClient([
            ['status' => 429, 'body' => (string) $body],
            ['lines' => []],
        ], sleeps: $sleeps);

        $this->runStream($client);

        $this->assertNotNull($sleeps);
        $this->assertArrayHasKey(0, $sleeps);
        $this->assertGreaterThan(60, $sleeps[0], 'the wait must run until the quarantine expires');
    }

    public function testAnOrdinaryRateLimitCountsAsATransportError(): void
    {
        $sleeps = [];
        [$client] = $this->streamingClient([
            ['status' => 429, 'body' => '{"error":"rate_limited"}'],
            ['lines' => []],
        ], sleeps: $sleeps);

        $this->runStream($client);

        // The first two steps of the reconnect schedule: a stream that delivers
        // nothing never connected, so it is the second error.
        $this->assertSame([1, 2], $sleeps);
    }

    public function testReconnectBackoffDoublesAndIsCapped(): void
    {
        $sleeps = [];
        $episodes = array_fill(0, 9, FakeSseTransport::transportError());

        [$client] = $this->streamingClient($episodes, sleeps: $sleeps);
        $this->runStream($client, maxErrors: 10);

        $this->assertSame([1, 2, 4, 8, 16, 30, 30, 30, 30], $sleeps);
    }

    /**
     * A programming error is not a transport failure. \Error must travel
     * straight out instead of being retried in a loop that can never succeed.
     */
    public function testAProgrammingErrorIsNotRetried(): void
    {
        [$client] = $this->streamingClient([['throw' => new \TypeError('bad call')]]);

        $this->expectException(\TypeError::class);
        $client->connectStream();
    }

    // ── Error budget ──────────────────────────────────────────────────────────

    /** The client's clock follows how long the scripted connections stayed up. */
    private function followTransportClock(NexusClient $client, FakeSseTransport $transport): void
    {
        $base = time();
        (new \ReflectionProperty(NexusClient::class, 'clock'))
            ->setValue($client, static fn (): int => $base + $transport->elapsed);
    }

    /** @return array{lines: list<string>, uptime: int, throw: \Throwable} */
    private static function connectedThenBroken(int $uptime): array
    {
        return ['lines' => [': ping'], 'uptime' => $uptime] + FakeSseTransport::transportError();
    }

    public function testAConnectionThatHeldRestartsTheBudgetHoweverItEnded(): void
    {
        $sleeps = [];
        $transport = new FakeSseTransport([
            FakeSseTransport::transportError(),
            FakeSseTransport::transportError(),
            self::connectedThenBroken(3600),
            FakeSseTransport::transportError(),
            FakeSseTransport::transportError(),
            self::connectedThenBroken(3600),
        ]);
        [$client] = $this->streamingClient([], sleeps: $sleeps, transport: $transport);
        $this->followTransportClock($client, $transport);

        $this->runStream($client);

        // Never three in a row, so no fallback; after each hour-long connection
        // the reconnect applies 1-3s jitter and the backoff starts again at 1s.
        $this->assertNotNull($sleeps);
        $this->assertCount(6, $sleeps);
        $this->assertSame([1, 2], [$sleeps[0] ?? null, $sleeps[1] ?? null]);
        $this->assertGreaterThanOrEqual(1, $sleeps[2] ?? 0);
        $this->assertLessThanOrEqual(3, $sleeps[2] ?? 0);
        $this->assertSame([1, 2], [$sleeps[3] ?? null, $sleeps[4] ?? null]);
        $this->assertGreaterThanOrEqual(1, $sleeps[5] ?? 0);
        $this->assertLessThanOrEqual(3, $sleeps[5] ?? 0);
    }

    public function testAConnectionThatEndsWithinThirtySecondsCountsAsAnError(): void
    {
        $sleeps = [];
        $transport = new FakeSseTransport([
            ['lines' => [': ping'], 'uptime' => 5],
            ['lines' => [': ping'], 'uptime' => 5],
            ['lines' => [': ping'], 'uptime' => 29],
        ]);
        [$client] = $this->streamingClient([], array_fill(0, 5, $this->jsonResponse(200, $this->syncBody())), $sleeps, transport: $transport);
        $this->followTransportClock($client, $transport);

        $this->runStream($client);

        // A flapping endpoint backs off and then falls back to polling.
        $this->assertSame([1, 2, 60, 60, 60, 60, 60], $sleeps);
    }

    public function testASwitchedOffEnvironmentWaitsFiveMinutesWithoutCountingAsAnError(): void
    {
        $sleeps = [];
        $logger = new CapturingLogger();
        [$client] = $this->streamingClient([
            ['status' => 403, 'body' => '{"error":"environment_disabled"}'],
            ['status' => 403, 'body' => '{"error":"environment_disabled"}'],
            ['status' => 403, 'body' => '{"error":"environment_disabled"}'],
            ['status' => 403, 'body' => '{"error":"environment_disabled"}'],
        ], sleeps: $sleeps, config: new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: 'wxs_test',
            logger: $logger,
        ));

        $this->runStream($client);

        $this->assertSame([300, 300, 300, 300], $sleeps);
        $this->assertNotContains('nexus: SSE max errors reached, falling back to TTL polling', $logger->messagesAt('error'));
        $this->assertCount(1, array_filter(
            $logger->messagesAt('warning'),
            static fn (string $m): bool => str_contains($m, 'switched off'),
        ));
    }

    public function testAResyncThatEndsInASwitchedOffEnvironmentAlsoWaits(): void
    {
        $sleeps = [];
        [$client] = $this->streamingClient(
            [FakeSseTransport::event('resync')],
            [$this->jsonResponse(403, '{"error":"environment_disabled"}')],
            $sleeps,
        );

        $this->runStream($client);

        $this->assertSame([300], $sleeps);
    }

    public function testARefusedStreamCarriesItsStatusAndCode(): void
    {
        $logger = new CapturingLogger();
        [$client] = $this->streamingClient([['status' => 403, 'body' => '{"error":"stream_denied"}']], config: new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: 'wxs_test',
            logger: $logger,
        ));

        $this->runStream($client);

        $errors = array_column(array_filter($logger->records, static fn (array $r): bool => $r['message'] === 'nexus: SSE transport error'), 'context');
        $this->assertSame('nexus: stream failed with HTTP 403 (stream_denied)', $errors[0]['error'] ?? null);
    }

    // ── Polling fallback ──────────────────────────────────────────────────────

    /**
     * The point of the fallback is that the application keeps seeing current
     * configuration while the stream is down. Sleeping the whole cooldown in
     * one block froze the process for up to an hour and refreshed nothing; the
     * window is spent syncing on the configured TTL instead.
     */
    public function testTtlPollingReallyRunsDuringTheCooldownWindow(): void
    {
        $sleeps = [];
        $config = new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: 'wxs_test',
            ttl: 60,
            sseReconnectCooldown: 5, // 5 minutes = 300s = five 60s slices
        );

        $episodes = array_merge(
            array_fill(0, 3, FakeSseTransport::transportError()),
            [['lines' => []]],
        );
        // Five polling syncs happen inside the window, then the stream retries.
        $httpResponses = array_fill(0, 5, $this->jsonResponse(200, $this->syncBody()));

        [$client] = $this->streamingClient($episodes, $httpResponses, $sleeps, $config);
        $this->runStream($client);

        // 1s and 2s of reconnect backoff, five 60s polling slices, then the
        // first step of the next round.
        $this->assertSame([1, 2, 60, 60, 60, 60, 60, 1], $sleeps);
    }

    public function testTheCooldownScheduleAdvancesBetweenWindows(): void
    {
        $sleeps = [];
        $config = new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: 'wxs_test',
            ttl: 120,
            sseReconnectCooldown: [2, 4],
        );

        // Two full rounds of maxErrors failures produce two cooldown windows.
        $episodes = array_fill(0, 4, FakeSseTransport::transportError());
        $httpResponses = array_fill(0, 4, $this->jsonResponse(200, $this->syncBody()));

        [$client] = $this->streamingClient($episodes, $httpResponses, $sleeps, $config);
        $this->runStream($client, maxErrors: 2);

        // Round 1: one 1s backoff, then a 120s window (2 minutes, one slice).
        // Round 2: one 1s backoff, then a 240s window (4 minutes, two slices).
        $this->assertSame([1, 120, 1, 120, 120], $sleeps);
    }

    public function testTheFallbackIsReportedThroughTheLogger(): void
    {
        $logger = new CapturingLogger();
        $config = new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: 'wxs_test',
            ttl: 60,
            logger: $logger,
            sseReconnectCooldown: 1,
        );

        $sleeps = [];
        $episodes = array_merge(array_fill(0, 3, FakeSseTransport::transportError()), [['lines' => []]]);
        [$client] = $this->streamingClient($episodes, [$this->jsonResponse(200, $this->syncBody())], $sleeps, $config);
        $this->runStream($client);

        $errors = $logger->messagesAt('error');
        $this->assertContains('nexus: SSE transport error', $errors);
        $this->assertContains('nexus: SSE max errors reached, falling back to TTL polling', $errors);
        $this->assertContains('nexus: SSE reconnecting', $logger->messagesAt('info'));
    }

    // ── Availability ──────────────────────────────────────────────────────────

    /**
     * Losing live updates is a degradation, not a failure: the error names what
     * is missing and says plainly that polling still works.
     */
    public function testAnUnavailableTransportFailsWithAnActionableMessage(): void
    {
        [$client] = $this->streamingClient([], transport: new FakeSseTransport([], available: false));

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('nexus: live updates need a streaming-capable transport');
        $client->connectStream();
    }

    public function testPollingKeepsWorkingWithoutAStreamingTransport(): void
    {
        [$client] = $this->streamingClient(
            [],
            [$this->jsonResponse(200, $this->syncBody())],
            transport: new FakeSseTransport([], available: false),
        );

        $this->assertSame('localhost', $client->getConfig('db_host'));
    }

    public function testTheCurlTransportReportsItsOwnAvailability(): void
    {
        $transport = new CurlSseTransport();
        $this->assertSame(\extension_loaded('curl'), $transport->isAvailable());
        $this->assertStringContainsString('curl', $transport->unavailableReason());
    }
}
