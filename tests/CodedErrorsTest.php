<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\CallableWifCredentialSource;
use WestyxNexus\Exceptions\NexusAbAddonNotAvailableException;
use WestyxNexus\Exceptions\NexusApiException;
use WestyxNexus\Exceptions\NexusEnvironmentDisabledException;
use WestyxNexus\Exceptions\NexusServiceLockedException;
use WestyxNexus\Exceptions\NexusSessionExpiredException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\CapturingLogger;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\RequestRecorder;
use WestyxNexus\WifConfig;
use WestyxNexus\WifProvider;

/**
 * Status and error code on API failures, the switched-off environment, and a WIF
 * refresh that fails while the session is still valid.
 */
class CodedErrorsTest extends ClientTestCase
{
    private const DISABLED = '{"error":"environment_disabled"}';
    private const LOCKED = '{"error":"service_locked"}';

    private function config(?CapturingLogger $logger = null, int $ttl = 0): NexusConfig
    {
        return new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: $ttl, logger: $logger);
    }

    // ── Coded errors ──────────────────────────────────────────────────────────

    public function testASwitchedOffEnvironmentFailsCreateByName(): void
    {
        try {
            NexusClient::create($this->config(), $this->mockHttp([$this->jsonResponse(403, self::DISABLED)]));
            $this->fail('create() must throw');
        } catch (NexusEnvironmentDisabledException $e) {
            $this->assertSame('sync', $e->operation);
            $this->assertSame(403, $e->status);
            $this->assertSame(403, $e->getCode());
            $this->assertSame(NexusEnvironmentDisabledException::CODE, $e->errorCode);
            $this->assertStringContainsString('switched off', $e->getMessage());
        }
    }

    public function testALockedServiceFailsCreateByName(): void
    {
        try {
            NexusClient::create($this->config(), $this->mockHttp([$this->jsonResponse(423, self::LOCKED)]));
            $this->fail('create() must throw');
        } catch (NexusServiceLockedException $e) {
            $this->assertSame('sync', $e->operation);
            $this->assertSame(423, $e->status);
            $this->assertSame(423, $e->getCode());
            $this->assertSame(NexusServiceLockedException::CODE, $e->errorCode);
            $this->assertStringContainsString('locked', $e->getMessage());
        }
    }

    public function testAnotherForbiddenCarriesItsCodeAndNotTheBody(): void
    {
        $client = $this->skClient([$this->jsonResponse(403, '{"error":"scope_denied","detail":"secret detail"}')]);

        try {
            $client->setSecret('k', 'v');
            $this->fail('setSecret() must throw');
        } catch (NexusApiException $e) {
            $this->assertNotInstanceOf(NexusEnvironmentDisabledException::class, $e);
            $this->assertSame('setSecret', $e->operation);
            $this->assertSame(403, $e->status);
            $this->assertSame('scope_denied', $e->errorCode);
            $this->assertSame('nexus: setSecret failed with HTTP 403 (scope_denied)', $e->getMessage());
        }
    }

    public function testACodeThatIsNotAnIdentifierIsNotEchoed(): void
    {
        $client = $this->skClient([$this->jsonResponse(500, '{"error":"line one\nline two"}')]);

        try {
            $client->deleteSecret('k');
            $this->fail('deleteSecret() must throw');
        } catch (NexusApiException $e) {
            $this->assertNull($e->errorCode);
            $this->assertSame('nexus: deleteSecret failed with HTTP 500', $e->getMessage());
        }
    }

    public function testEvaluateAbTellsASwitchedOffEnvironmentFromTheAddonGate(): void
    {
        $client = $this->skClient([
            $this->jsonResponse(403, self::DISABLED),
            $this->jsonResponse(403, '{"error":"ab_testing_addon_not_active"}'),
        ]);

        try {
            $client->evaluateAb(['dark_mode'], 'u1');
            $this->fail('evaluateAb() must throw');
        } catch (NexusEnvironmentDisabledException $e) {
            $this->assertSame('evaluateAb', $e->operation);
        }

        $this->expectException(NexusAbAddonNotAvailableException::class);
        $client->evaluateAb(['dark_mode'], 'u1');
    }

    // ── The background refresh while the environment is off ───────────────────

    public function testTheCachedSnapshotServesAndTheRefreshWaitsFiveMinutes(): void
    {
        $logger = new CapturingLogger();
        $history = new RequestRecorder();
        $client = NexusClient::create($this->config($logger), $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(403, self::DISABLED),
            $this->jsonResponse(403, self::DISABLED),
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(403, self::DISABLED),
        ], $history));

        $this->assertSame('localhost', $client->getConfig('db_host'));
        $this->assertSame(['db_host' => 'localhost'], $client->getAllConfigs());
        $this->assertTrue($client->getFlag('dark_mode'));
        $this->assertCount(2, $history, 'no second request inside the hold');

        $this->advanceClock($client, 301);
        $client->getConfig('db_host');
        $this->assertCount(3, $history);

        $warnings = static fn (): int => count(array_filter(
            $logger->messagesAt('warning'),
            static fn (string $m): bool => str_contains($m, 'switched off'),
        ));
        $this->assertSame(1, $warnings(), 'one warning while it stays off');

        $this->advanceClock($client, 602);
        $client->getConfig('db_host');
        $this->advanceClock($client, 603);
        $client->getConfig('db_host');
        $this->assertCount(5, $history);
        $this->assertSame(2, $warnings(), 'a success clears it, so the next refusal is reported again');
        $this->assertNotContains('nexus: refresh failed, serving the cached snapshot', $logger->messagesAt('error'));
    }

    public function testAnExplicitSyncStillThrowsWhileTheEnvironmentIsOff(): void
    {
        $client = $this->skClient([$this->jsonResponse(403, self::DISABLED)]);

        $this->expectException(NexusEnvironmentDisabledException::class);
        $client->sync();
    }

    // ── WIF ───────────────────────────────────────────────────────────────────

    private function wifConfig(?CapturingLogger $logger = null): NexusConfig
    {
        return new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            ttl: 0,
            logger: $logger,
            wif: new WifConfig(
                provider: WifProvider::KUBERNETES,
                credentialSource: CallableWifCredentialSource::oidc(static fn (): string => 'oidc'),
            ),
        );
    }

    private function exchangeBody(string $token, int $expiresIn = 3600): string
    {
        return json_encode(['session_token' => $token, 'expires_in' => $expiresIn], JSON_THROW_ON_ERROR);
    }

    public function testARefusedExchangeIsTheEnvironmentError(): void
    {
        try {
            NexusClient::create($this->wifConfig(), $this->mockHttp([$this->jsonResponse(403, self::DISABLED)]));
            $this->fail('create() must throw');
        } catch (NexusEnvironmentDisabledException $e) {
            $this->assertSame('token-exchange', $e->operation);
        }
    }

    public function testAnotherRefusedExchangeCarriesItsStatusAndCode(): void
    {
        try {
            NexusClient::create($this->wifConfig(), $this->mockHttp([
                $this->jsonResponse(400, '{"error":"invalid_audience","detail":"the token you sent"}'),
            ]));
            $this->fail('create() must throw');
        } catch (NexusApiException $e) {
            $this->assertSame('nexus: token-exchange failed with HTTP 400 (invalid_audience)', $e->getMessage());
        }
    }

    public function testARefreshThatFailsWhileTheSessionIsValidKeepsTheSession(): void
    {
        $logger = new CapturingLogger();
        $history = new RequestRecorder();
        $client = NexusClient::create($this->wifConfig($logger), $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody('jwt-1')),
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(503, '{}'),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history));

        // Inside the 60-second refresh window, before expiry.
        $this->advanceClock($client, 3570);
        $this->assertSame('localhost', $client->getConfig('db_host'));

        $this->assertCount(4, $history);
        $this->assertSame('Bearer jwt-1', $this->requestAt($history, 3)->getHeaderLine('Authorization'));
        $this->assertContains(
            'nexus: WIF refresh failed, the current session is used until it expires',
            $logger->messagesAt('warning'),
        );
    }

    public function testOnceTheSessionHasExpiredAFailedRefreshFailsClosed(): void
    {
        $client = NexusClient::create($this->wifConfig(), $this->mockHttp([
            $this->jsonResponse(200, $this->exchangeBody('jwt-1')),
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(503, '{}'),
        ]));

        $this->advanceClock($client, 3601);

        try {
            $client->getConfig('db_host');
            $this->fail('the read must fail closed');
        } catch (NexusSessionExpiredException $e) {
            $this->assertInstanceOf(NexusApiException::class, $e->getPrevious());
        }
    }

    public function testASwitchedOffEnvironmentAtRefreshIsNotReportedAsAnExpiredSession(): void
    {
        $logger = new CapturingLogger();
        $client = NexusClient::create($this->wifConfig($logger), $this->mockHttp([
            $this->jsonResponse(200, $this->exchangeBody('jwt-1')),
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(403, self::DISABLED),
        ]));

        $this->advanceClock($client, 3601);

        // A read serves the cache; the cause is the environment, not the credential.
        $this->assertSame('localhost', $client->getConfig('db_host'));
        $this->assertSame(['db_host' => 'localhost'], $client->getAllConfigs());
        $this->assertCount(1, array_filter(
            $logger->messagesAt('warning'),
            static fn (string $m): bool => str_contains($m, 'switched off'),
        ));
    }
}
