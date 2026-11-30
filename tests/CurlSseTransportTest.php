<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\TestCase;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Http\CurlSseTransport;

/**
 * The streaming transport against a real socket.
 *
 * Everything here needs an actual connection to mean anything. Whether a
 * deadline fires, whether a line split across a TCP write is reassembled
 * correctly, and whether a refused stream reports its status are all properties
 * of the transport plus the network, and reading the source is not evidence
 * about any of them.
 */
class CurlSseTransportTest extends TestCase
{
    /** @var list<resource> */
    private array $processes = [];

    protected function setUp(): void
    {
        if (!\extension_loaded('curl')) {
            $this->markTestSkipped('ext-curl is required for the streaming transport');
        }
        if (!\function_exists('proc_open')) {
            $this->markTestSkipped('proc_open is required to run the test server');
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->processes as $process) {
            if (is_resource($process)) {
                proc_terminate($process);
                proc_close($process);
            }
        }
        $this->processes = [];
    }

    /** Start the scripted server and return the port it bound. */
    private function startServer(string $mode): int
    {
        $script = __DIR__ . '/Support/sse-server.php';
        $binary = PHP_BINARY;

        $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $process = proc_open(
            [$binary, $script, '0', $mode],
            $descriptors,
            $pipes,
        );

        if (!is_resource($process)) {
            $this->markTestSkipped('could not start the test server');
        }
        $this->processes[] = $process;

        $port = trim((string) fgets($pipes[1]));
        if ($port === '' || !ctype_digit($port)) {
            $this->markTestSkipped('the test server did not report a port');
        }

        return (int) $port;
    }

    /**
     * @return array{0: \WestyxNexus\Http\SseResponse, 1: list<string>}
     */
    private function stream(string $mode, int $idleTimeout = 5, int $connectTimeout = 5): array
    {
        $port = $this->startServer($mode);
        $lines = [];

        $response = (new CurlSseTransport())->stream(
            "http://127.0.0.1:{$port}/v1/stream",
            ['X-Nexus-API-Key' => 'wxs_test'],
            $connectTimeout,
            $idleTimeout,
            static function (string $line) use (&$lines): void {
                $lines[] = $line;
            },
        );

        return [$response, $lines];
    }

    public function testEventsAreDeliveredLineByLine(): void
    {
        [$response, $lines] = $this->stream('events');

        $this->assertSame(200, $response->status);
        $this->assertContains('event: resync', $lines);
        $this->assertContains('event: flag.toggled', $lines);
        $this->assertContains('event: secret.updated', $lines);
        $this->assertContains(': keepalive', $lines);
        $this->assertContains('', $lines, 'the blank line ending an event block must be delivered');
    }

    /**
     * A line split across TCP writes must be reassembled from bytes, not
     * decoded per chunk. Splitting a multi-byte character across the boundary
     * is what turns a per-chunk decode into replacement characters in a
     * document that still parses.
     */
    public function testALineSplitAcrossWritesIsReassembledIntact(): void
    {
        [$response, $lines] = $this->stream('split');

        $this->assertSame(200, $response->status);
        $data = array_values(array_filter($lines, static fn (string $l): bool => str_starts_with($l, 'data:')));
        $this->assertCount(1, $data);
        $this->assertStringContainsString('árvíztűrő', $data[0]);
        $this->assertSame('{"note":"árvíztűrő"}', trim(substr($data[0], 5)));
    }

    public function testTheRequestCarriesTheAuthAndEventStreamHeaders(): void
    {
        [, $lines] = $this->stream('headers');

        $echoed = implode("\n", $lines);
        $this->assertStringContainsString('X-Nexus-API-Key: wxs_test', $echoed);
        $this->assertMatchesRegularExpression('#X-Nexus-SDK: php/\d+\.\d+\.\d+#', $echoed);
        $this->assertStringContainsString('Accept: text/event-stream', $echoed);
        $this->assertStringContainsString('Cache-Control: no-cache', $echoed);
    }

    public function testNon200HugeErrorBodyIsBoundedAndAbortedCleanly(): void
    {
        [$response] = $this->stream('huge-error');

        $this->assertSame(500, $response->status);
        $this->assertSame(4096, strlen($response->errorBody));
    }

    public function testUtf8BomAndStandaloneCarriageReturnsAreParsedPerWhatwg(): void
    {
        [$response, $lines] = $this->stream('cr-bom');

        $this->assertSame(200, $response->status);
        $this->assertSame(['event: resync', 'data: {}', ''], $lines);
    }

    public function testCrlfHeaderInjectionIsRejected(): void
    {
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('invalid SSE request header value');

        (new CurlSseTransport())->stream(
            'http://127.0.0.1:9/v1/stream',
            ['X-Nexus-API-Key' => "wxs_test\r\nX-Injected: evil"],
            1,
            1,
            static function (string $line): void {
            },
        );
    }

    /**
     * The deadline that matters. Without it, a connection a load balancer has
     * silently reaped stays open and reads as healthy for the life of the
     * process - the SDK simply never notices the stream is dead.
     */
    public function testAnIdleStreamIsClosedByTheIdleDeadline(): void
    {
        $started = microtime(true);
        [$response] = $this->stream('silent', idleTimeout: 2);
        $elapsed = microtime(true) - $started;

        $this->assertSame(200, $response->status);
        $this->assertGreaterThanOrEqual(1.5, $elapsed, 'the deadline must not fire early');
        $this->assertLessThan(10.0, $elapsed, 'an idle stream must not be held open indefinitely');
    }

    public function testARefusedStreamReportsItsStatusAndBody(): void
    {
        [$response] = $this->stream('status');

        $this->assertSame(429, $response->status);
        $this->assertStringContainsString('quarantined', $response->errorBody);
        $this->assertStringContainsString('bulk_delete', $response->errorBody);
    }

    /**
     * The connect deadline is separate from the idle deadline: a black-holed
     * address must fail while connecting rather than hang.
     */
    public function testTheConnectDeadlineIsEnforced(): void
    {
        $started = microtime(true);

        try {
            // 203.0.113.0/24 is TEST-NET-3: reserved for documentation, so
            // nothing answers and the connection attempt simply hangs.
            (new CurlSseTransport())->stream(
                'http://203.0.113.1:9/v1/stream',
                [],
                1,
                60,
                static function (string $line): void {
                },
            );
            $this->fail('expected the connect deadline to fire');
        } catch (NexusException $e) {
            $this->assertStringContainsString('SSE transport error', $e->getMessage());
        }

        $this->assertLessThan(10.0, microtime(true) - $started);
    }

    /**
     * An exception raised by the line handler cannot be allowed to cross the
     * curl callback boundary; it is captured, the transfer is aborted, and it
     * is rethrown once curl has returned.
     */
    public function testAnExceptionFromTheLineHandlerPropagates(): void
    {
        $port = $this->startServer('events');

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('raised by the handler');

        (new CurlSseTransport())->stream(
            "http://127.0.0.1:{$port}/v1/stream",
            [],
            5,
            5,
            static function (string $line): void {
                if (str_starts_with($line, 'event:')) {
                    throw new NexusException('raised by the handler');
                }
            },
        );
    }
}
