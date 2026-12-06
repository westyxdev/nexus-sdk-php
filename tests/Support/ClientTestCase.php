<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Support;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use WestyxNexus\DevCredentials;
use WestyxNexus\Http\AzureEntraTokenClient;
use WestyxNexus\Http\MetadataClient;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\WifContext;

/**
 * Shared fixtures for the client tests.
 *
 * Guzzle appears here only as a PSR-18 implementation with a convenient mock
 * handler; the SDK itself depends on PSR-18, not on Guzzle specifically.
 */
abstract class ClientTestCase extends TestCase
{
    /**
     * @param array<int, mixed> $responses
     */
    protected function mockHttp(array $responses): GuzzleClient
    {
        return new GuzzleClient(['handler' => HandlerStack::create(new MockHandler($responses))]);
    }

    /**
     * Like mockHttp() but records every outgoing request, so a test can assert
     * on the headers, URLs and bodies the SDK actually produced.
     *
     * @param array<int, mixed> $responses
     */
    protected function mockHttpWithHistory(array $responses, RequestRecorder $history): GuzzleClient
    {
        $stack = HandlerStack::create(new MockHandler($responses));
        $stack->push(static function (callable $handler) use ($history): callable {
            return static function (RequestInterface $request, array $options) use ($handler, $history) {
                $history->record($request);

                return $handler($request, $options);
            };
        });

        return new GuzzleClient(['handler' => $stack]);
    }

    /**
     * The request recorded at $index.
     *
     * Fails with a useful message when a test expects a request that was never
     * made, rather than raising an undefined-index error.
     */
    protected function requestAt(RequestRecorder $history, int $index): RequestInterface
    {
        $request = $history->request($index);

        if ($request === null) {
            $this->fail(sprintf('no request was recorded at index %d (%d recorded)', $index, count($history)));
        }

        return $request;
    }

    /**
     * Decode a captured request's JSON body into an object map.
     *
     * @return array<string, mixed>
     */
    protected function decodeBody(RequestInterface $request): array
    {
        $decoded = json_decode((string) $request->getBody(), true);
        self::assertIsArray($decoded);

        /** @var array<string, mixed> $decoded a JSON object always has string keys */
        return $decoded;
    }

    /**
     * @param array<string, mixed> $extra
     */
    protected function syncBody(array $extra = []): string
    {
        return json_encode(array_merge([
            'synced_at' => '2026-06-01T10:00:00Z',
            'key_type' => 'sk',
            'service_kind' => 'backend',
            'configs' => ['db_host' => ['value' => 'localhost', 'source' => 'service']],
            'secrets' => ['db_pass' => ['value' => 'hunter2', 'version' => 1, 'type' => 'text']],
            'flags' => ['dark_mode' => ['is_active' => true]],
        ], $extra), JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<string, string> $headers
     */
    protected function jsonResponse(int $status, string $body = '', array $headers = []): Response
    {
        return new Response($status, array_merge(['Content-Type' => 'application/json'], $headers), $body);
    }

    /**
     * A client whose first response is the standard secret-key snapshot.
     *
     * @param array<int, mixed> $extraResponses
     */
    protected function skClient(array $extraResponses = [], ?NexusConfig $config = null): NexusClient
    {
        $responses = array_merge([$this->jsonResponse(200, $this->syncBody())], $extraResponses);

        return NexusClient::create(
            $config ?? new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 60),
            $this->mockHttp($responses),
        );
    }

    /** Advance the client's injected clock forward by $seconds. */
    protected function advanceClock(NexusClient $client, int $seconds): void
    {
        $ref = new \ReflectionProperty(NexusClient::class, 'clock');
        $base = time();
        $ref->setValue($client, static fn (): int => $base + $seconds);
    }

    /**
     * Replace sleep() with a recorder, so the reconnect and polling schedules
     * can be exercised without a test taking minutes.
     *
     * @param array<int, int> $recorded
     */
    protected function captureSleeps(NexusClient $client, array &$recorded): void
    {
        $ref = new \ReflectionProperty(NexusClient::class, 'sleeper');
        $ref->setValue($client, static function (int $seconds) use (&$recorded): void {
            $recorded[] = $seconds;
        });
    }

    /**
     * A WIF resolution context wired to test doubles: a fixed clock, an
     * unreachable metadata endpoint unless one is supplied, and a credentials
     * directory the test owns.
     */
    protected function wifContext(
        string $baseUrl = 'https://test.westyx.dev',
        ?MetadataClient $metadata = null,
        ?DevCredentials $devCredentials = null,
        ?int $now = null,
        int $refreshWindow = 60,
        string $audience = '',
        ?AzureEntraTokenClient $entraTokenClient = null,
        bool $allowLoopbackEntraHttp = false,
        ?string $k8sTokenPath = null,
    ): WifContext {
        $at = $now ?? time();

        return new WifContext(
            baseUrl: $baseUrl,
            clock: static fn (): int => $at,
            refreshWindow: $refreshWindow,
            configuredAudience: $audience,
            metadata: $metadata ?? new FakeMetadataClient(),
            devCredentials: $devCredentials,
            entraTokenClient: $entraTokenClient,
            allowLoopbackEntraHttp: $allowLoopbackEntraHttp,
            k8sTokenPath: $k8sTokenPath,
        );
    }
}
