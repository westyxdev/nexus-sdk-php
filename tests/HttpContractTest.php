<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use WestyxNexus\Exceptions\NexusAbAddonNotAvailableException;
use WestyxNexus\Exceptions\NexusApiException;
use WestyxNexus\Exceptions\NexusBillingException;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Exceptions\NexusNotFoundException;
use WestyxNexus\Exceptions\NexusQuarantinedException;
use WestyxNexus\Exceptions\NexusRateLimitedException;
use WestyxNexus\Exceptions\NexusUnauthorizedException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\RequestRecorder;

/**
 * The HTTP contract every endpoint shares.
 *
 * PSR-18 clients return 4xx and 5xx rather than throwing, so each status has to
 * be recognised explicitly - a missed check turns an HTTP 401 into a
 * successful-looking empty result. And because the mapping is shared, a
 * condition reports identically wherever it occurs: a rate limit is a rate
 * limit on an A/B evaluation just as it is on a sync.
 */
class HttpContractTest extends ClientTestCase
{
    /**
     * Invoke a write/read call on a freshly synced client whose next response
     * is $status.
     *
     * @param array<string, string> $headers
     */
    private function callWith(int $status, string $operation, string $body = '{}', array $headers = []): void
    {
        $client = $this->skClient([$this->jsonResponse($status, $body, $headers)]);

        match ($operation) {
            'setSecret' => $client->setSecret('k', 'v'),
            'deleteSecret' => $client->deleteSecret('k'),
            'deleteSecretVersion' => $client->deleteSecretVersion('k', 1),
            'evaluateAb' => $client->evaluateAb(['f'], 'user-1'),
            default => throw new \LogicException("unknown operation {$operation}"),
        };
    }

    /** @return iterable<string, array{string}> */
    public static function operations(): iterable
    {
        yield 'setSecret' => ['setSecret'];
        yield 'deleteSecret' => ['deleteSecret'];
        yield 'deleteSecretVersion' => ['deleteSecretVersion'];
        yield 'evaluateAb' => ['evaluateAb'];
    }

    #[DataProvider('operations')]
    public function test401IsUnauthorizedOnEveryEndpoint(string $operation): void
    {
        $this->expectException(NexusUnauthorizedException::class);
        $this->callWith(401, $operation);
    }

    #[DataProvider('operations')]
    public function test402IsBillingOnEveryEndpoint(string $operation): void
    {
        $this->expectException(NexusBillingException::class);
        $this->callWith(402, $operation);
    }

    #[DataProvider('operations')]
    public function test404IsNotFoundOnEveryEndpoint(string $operation): void
    {
        $this->expectException(NexusNotFoundException::class);
        $this->callWith(404, $operation);
    }

    #[DataProvider('operations')]
    public function test429IsRateLimitedOnEveryEndpoint(string $operation): void
    {
        $this->expectException(NexusRateLimitedException::class);
        $this->callWith(429, $operation, '{"error":"rate_limited"}');
    }

    #[DataProvider('operations')]
    public function testRetryAfterSurvivesOnEveryEndpoint(string $operation): void
    {
        try {
            $this->callWith(429, $operation, '{}', ['Retry-After' => '42']);
            $this->fail('expected a rate-limit exception');
        } catch (NexusRateLimitedException $e) {
            $this->assertSame(42, $e->retryAfterSeconds);
        }
    }

    #[DataProvider('operations')]
    public function testQuarantineIsRecognisedOnEveryEndpoint(string $operation): void
    {
        $body = json_encode([
            'error' => 'quarantined',
            'reason' => 'bulk_delete',
            'expires_at' => '2026-06-01T11:00:00Z',
        ]);

        try {
            $this->callWith(429, $operation, (string) $body);
            $this->fail('expected a quarantine exception');
        } catch (NexusQuarantinedException $e) {
            $this->assertSame('bulk_delete', $e->reason);
            $this->assertSame('2026-06-01T11:00:00Z', $e->expiresAt);
        }
    }

    public function testSyncMapsEveryStatusToo(): void
    {
        foreach ([
            401 => NexusUnauthorizedException::class,
            402 => NexusBillingException::class,
            404 => NexusNotFoundException::class,
            429 => NexusRateLimitedException::class,
        ] as $status => $expected) {
            try {
                NexusClient::create(
                    new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
                    $this->mockHttp([$this->jsonResponse($status, '{}')]),
                );
                $this->fail("expected {$expected} for status {$status}");
            } catch (NexusException $e) {
                $this->assertInstanceOf($expected, $e);
            }
        }
    }

    /** 403 on evaluate-ab is the add-on gate only when carrying the add-on error code. */
    public function testEvaluateAb403NamesTheAddon(): void
    {
        $this->expectException(NexusAbAddonNotAvailableException::class);
        $this->expectExceptionMessage('AB Testing add-on not available');
        $this->callWith(403, 'evaluateAb', '{"error":"ab_testing_addon_not_active"}');
    }

    public function testEvaluateAb403LegacyAddonStringStillMaps(): void
    {
        $this->expectException(NexusAbAddonNotAvailableException::class);
        $this->callWith(403, 'evaluateAb', '{"error":"ab_testing add-on not active"}');
    }

    public function testEvaluateAbUnrelated403DoesNotMisclassifyAsAddon(): void
    {
        try {
            $this->callWith(403, 'evaluateAb', '{"error":"developer_wif_env_not_allowed"}');
            $this->fail('expected NexusApiException');
        } catch (NexusApiException $e) {
            $this->assertSame(NexusApiException::class, get_class($e));
            $this->assertSame(403, $e->status);
            $this->assertSame('developer_wif_env_not_allowed', $e->errorCode);
        }
    }

    public function testAnUnmappedStatusNamesTheOperation(): void
    {
        $this->expectException(NexusApiException::class);
        $this->expectExceptionMessage('nexus: setSecret failed with HTTP 500');
        $this->callWith(500, 'setSecret');
    }

    public function testRetryAfterIgnoresANonNumericHeader(): void
    {
        try {
            $this->callWith(429, 'setSecret', '{}', ['Retry-After' => 'Wed, 21 Oct 2026 07:28:00 GMT']);
            $this->fail('expected a rate-limit exception');
        } catch (NexusRateLimitedException $e) {
            $this->assertNull($e->retryAfterSeconds);
        }
    }

    // ── Bounded reads ─────────────────────────────────────────────────────────

    /**
     * An oversized payload is a size error, not a truncated document. Reading
     * the whole body and cutting it afterwards hands the parser a half a JSON
     * object, which fails as "invalid response" and points nowhere near the
     * actual problem - after the payload has already been held in memory.
     */
    public function testAnOversizedSyncBodyIsReportedAsASizeError(): void
    {
        $huge = '{"key_type":"sk","configs":{},"flags":{},"secrets":{},"pad":"'
            . str_repeat('A', 11 * 1024 * 1024) . '"}';

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('nexus: sync response exceeded the 10485760 byte limit');

        NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $this->mockHttp([$this->jsonResponse(200, $huge)]),
        );
    }

    public function testAnOversizedEvaluateAbBodyIsReportedAsASizeError(): void
    {
        $huge = '{"results":{},"pad":"' . str_repeat('A', 2 * 1024 * 1024) . '"}';

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('nexus: evaluateAb response exceeded the 1048576 byte limit');

        $this->skClient([$this->jsonResponse(200, $huge)])->evaluateAb(['f'], 'user-1');
    }

    public function testAPayloadJustUnderTheLimitStillWorks(): void
    {
        $padding = str_repeat('A', 512 * 1024);
        $body = $this->syncBody(['configs' => ['pad' => ['value' => $padding]]]);

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $this->mockHttp([$this->jsonResponse(200, $body)]),
        );

        $this->assertSame($padding, $client->getConfig('pad'));
    }

    // ── Request encoding ──────────────────────────────────────────────────────

    /**
     * json_encode() returns false for a string that is not valid UTF-8. Sending
     * that as the request body means posting an empty payload and reporting
     * success, so the secret the caller asked to store never exists.
     */
    public function testAnUnencodableSecretValueIsRejectedRatherThanSentEmpty(): void
    {
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('nexus: setSecret request body could not be encoded as JSON');

        $this->skClient([$this->jsonResponse(201)])->setSecret('k', "\xB1\x31");
    }

    /** The failure names the operation, never the value that failed to encode. */
    public function testTheEncodingErrorDoesNotLeakTheValue(): void
    {
        try {
            $this->skClient([$this->jsonResponse(201)])->setSecret('k', "secret\xB1\x31material");
            $this->fail('expected an encoding failure');
        } catch (NexusException $e) {
            $this->assertStringNotContainsString('secret', $e->getMessage());
            $this->assertStringNotContainsString('material', $e->getMessage());
        }
    }

    // ── URL building ──────────────────────────────────────────────────────────

    public function testATrailingSlashOnTheBaseUrlDoesNotDoubleUp(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([$this->jsonResponse(200, $this->syncBody())], $history);

        NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev/', apiKey: 'wxs_test'),
            $http,
        );

        $this->assertSame('https://test.westyx.dev/v1/sync', (string) $this->requestAt($history, 0)->getUri());
    }

    public function testASecretKeyIsUrlEncodedInThePath(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(200),
        ], $history);

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $http,
        );
        $client->deleteSecret('a/b c');

        $this->assertStringEndsWith('/v1/secrets/a%2Fb%20c', (string) $this->requestAt($history, 1)->getUri());
    }

    public function testWritesCarryTheJsonContentType(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(201),
        ], $history);

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $http,
        );
        $client->setSecret('k', 'v');

        $request = $this->requestAt($history, 1);
        $this->assertSame('application/json', $request->getHeaderLine('Content-Type'));
        $this->assertSame('wxs_test', $request->getHeaderLine('X-Nexus-API-Key'));
        $this->assertSame('{"key":"k","value":"v","type":"text"}', (string) $request->getBody());
    }
}
