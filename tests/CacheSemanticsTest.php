<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Psr7\Request;
use WestyxNexus\Exceptions\NexusUnauthorizedException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\RequestRecorder;

/**
 * What a read returns once the cached snapshot is stale: a 304 or a brief
 * connection failure must still serve the last known config, flags, and
 * secrets rather than falling back to defaults.
 */
class CacheSemanticsTest extends ClientTestCase
{
    /**
     * @param array<int, mixed> $responses
     */
    private function expiringClient(array $responses): NexusClient
    {
        return NexusClient::create(
            // ttl 0: every read re-syncs, which is what puts the 304 and the
            // failure paths under test on every single call.
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 0),
            $this->mockHttp($responses),
        );
    }

    public function test304NotModifiedKeepsServingTheSnapshot(): void
    {
        $client = $this->expiringClient([
            $this->jsonResponse(200, $this->syncBody(), ['ETag' => '"abc"']),
            $this->jsonResponse(304),
            $this->jsonResponse(304),
        ]);

        $this->assertSame('localhost', $client->getConfig('db_host', 'DEFAULT'));
        $this->assertTrue($client->getFlag('dark_mode', false));
    }

    public function test304SendsTheStoredEtag(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->syncBody(), ['ETag' => '"abc"']),
            $this->jsonResponse(304),
        ], $history);

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 0),
            $http,
        );
        $client->getConfig('db_host');

        $this->assertSame('"abc"', $this->requestAt($history, 1)->getHeaderLine('If-None-Match'));
    }

    public function testTransientFailureServesTheLastKnownSnapshot(): void
    {
        $client = $this->expiringClient([
            $this->jsonResponse(200, $this->syncBody()),
            new ConnectException('connection refused', new Request('GET', '/v1/sync')),
        ]);

        $this->assertSame('localhost', $client->getConfig('db_host', 'DEFAULT'));
    }

    public function testTransientFailureAlsoServesSecretsAndFlags(): void
    {
        $client = $this->expiringClient([
            $this->jsonResponse(200, $this->syncBody()),
            new ConnectException('connection refused', new Request('GET', '/v1/sync')),
            new ConnectException('connection refused', new Request('GET', '/v1/sync')),
        ]);

        $this->assertSame('hunter2', $client->getSecret('db_pass'));
        $this->assertTrue($client->getFlag('dark_mode'));
    }

    /**
     * Serving stale data is the right answer for a network blip and the wrong
     * one for a rejected credential: an application must not keep running on a
     * snapshot it is no longer entitled to.
     */
    public function testRejectedCredentialsStillSurfaceRatherThanServingStaleData(): void
    {
        $client = $this->expiringClient([
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(401),
        ]);

        $this->expectException(NexusUnauthorizedException::class);
        $client->getConfig('db_host');
    }

    public function testAFreshSnapshotReplacesTheStaleOne(): void
    {
        $updated = $this->syncBody(['configs' => ['db_host' => ['value' => 'replica']]]);
        $client = $this->expiringClient([
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(200, $updated),
        ]);

        $this->assertSame('replica', $client->getConfig('db_host'));
    }
}
