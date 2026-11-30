<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use WestyxNexus\CallableWifCredentialSource;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Exceptions\NexusPublicKeyException;
use WestyxNexus\Exceptions\NexusSessionExpiredException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\RequestRecorder;
use WestyxNexus\WifConfig;
use WestyxNexus\WifProvider;

/**
 * The client's own surface: reads, writes, key-type enforcement, and the
 * Workload Identity Federation session lifecycle.
 *
 * The shared HTTP contract lives in HttpContractTest, cache behaviour in
 * CacheSemanticsTest, and value decoding in ConfigDecodingTest.
 */
class NexusClientTest extends ClientTestCase
{
    private function pkSyncBody(): string
    {
        return json_encode([
            'key_type' => 'pk',
            'service_kind' => 'frontend',
            'configs' => ['app_name' => ['value' => 'Westyx']],
            'flags' => ['beta' => ['is_active' => false]],
        ], JSON_THROW_ON_ERROR);
    }

    private function pkClient(): NexusClient
    {
        return NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxp_test'),
            $this->mockHttp([$this->jsonResponse(200, $this->pkSyncBody())]),
        );
    }

    // ── create() ──────────────────────────────────────────────────────────────

    public function testCreatePerformsTheInitialSync(): void
    {
        $this->assertSame('sk', $this->skClient()->getKeyType());
    }

    public function testCreateRequiresACredential(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('nexus: apiKey or wif must be configured');
        NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev'),
            $this->mockHttp([]),
        );
    }

    public function testAPublicKeyIsRecognised(): void
    {
        $this->assertSame('pk', $this->pkClient()->getKeyType());
    }

    // ── Read methods ──────────────────────────────────────────────────────────

    public function testGetConfigReturnsTheDecodedValue(): void
    {
        $this->assertSame('localhost', $this->skClient()->getConfig('db_host'));
    }

    public function testGetConfigReturnsTheDefaultForAMissingKey(): void
    {
        $this->assertSame('fallback', $this->skClient()->getConfig('missing', 'fallback'));
    }

    public function testGetSecretReturnsTheValue(): void
    {
        $this->assertSame('hunter2', $this->skClient()->getSecret('db_pass'));
    }

    public function testGetSecretReturnsNullForAMissingKey(): void
    {
        $this->assertNull($this->skClient()->getSecret('nope'));
    }

    public function testGetFlagReturnsTheState(): void
    {
        $this->assertTrue($this->skClient()->getFlag('dark_mode', false));
    }

    public function testGetFlagReturnsTheDefaultForAMissingKey(): void
    {
        $this->assertFalse($this->skClient()->getFlag('nonexistent', false));
        $this->assertTrue($this->skClient()->getFlag('nonexistent', true));
    }

    public function testGetAllConfigsReturnsTheMap(): void
    {
        $this->assertSame(['db_host' => 'localhost'], $this->skClient()->getAllConfigs());
    }

    public function testGetAllFlagsReturnsTheMap(): void
    {
        $this->assertSame(['dark_mode' => true], $this->skClient()->getAllFlags());
    }

    // ── Public keys are read-only ─────────────────────────────────────────────

    /**
     * A public key is meant to be shipped to a browser, so every operation that
     * could read or change a secret is refused before any request is made.
     */
    #[DataProvider('secretOperations')]
    public function testAPublicKeyCannotReachSecrets(string $operation): void
    {
        $client = $this->pkClient();

        $this->expectException(NexusPublicKeyException::class);

        match ($operation) {
            'getSecret' => $client->getSecret('db_pass'),
            'getSecretFilePath' => $client->getSecretFilePath('db_pass'),
            'setSecret' => $client->setSecret('k', 'v'),
            'deleteSecret' => $client->deleteSecret('k'),
            'deleteSecretVersion' => $client->deleteSecretVersion('k', 1),
            default => throw new \LogicException("unknown operation {$operation}"),
        };
    }

    /** @return iterable<string, array{string}> */
    public static function secretOperations(): iterable
    {
        yield 'getSecret' => ['getSecret'];
        yield 'getSecretFilePath' => ['getSecretFilePath'];
        yield 'setSecret' => ['setSecret'];
        yield 'deleteSecret' => ['deleteSecret'];
        yield 'deleteSecretVersion' => ['deleteSecretVersion'];
    }

    public function testAPublicKeyStillReadsConfigsAndFlags(): void
    {
        $client = $this->pkClient();
        $this->assertSame('Westyx', $client->getConfig('app_name'));
        $this->assertFalse($client->getFlag('beta'));
    }

    // ── Write methods ─────────────────────────────────────────────────────────

    public function testSetSecretAcceptsA201(): void
    {
        $this->skClient([$this->jsonResponse(201)])->setSecret('token', 'abc123');
        $this->expectNotToPerformAssertions();
    }

    public function testDeleteSecretAcceptsA200(): void
    {
        $this->skClient([$this->jsonResponse(200)])->deleteSecret('old_token');
        $this->expectNotToPerformAssertions();
    }

    public function testDeleteSecretVersionAcceptsA200(): void
    {
        $this->skClient([$this->jsonResponse(200)])->deleteSecretVersion('db_pass', 1);
        $this->expectNotToPerformAssertions();
    }

    // ── evaluateAb ────────────────────────────────────────────────────────────

    public function testEvaluateAbReturnsTheResultsMap(): void
    {
        $body = json_encode(['results' => ['checkout-v2' => true, 'old-flow' => false]], JSON_THROW_ON_ERROR);
        $results = $this->skClient([$this->jsonResponse(200, $body)])
            ->evaluateAb(['checkout-v2', 'old-flow'], 'user-123', ['plan' => 'pro']);

        $this->assertSame(['checkout-v2' => true, 'old-flow' => false], $results);
    }

    public function testEvaluateAbSendsTheUserAndAttributes(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(200, '{"results":{}}'),
        ], $history);

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $http,
        );
        $client->evaluateAb(['f'], 'user-9', ['plan' => 'pro']);

        $body = $this->decodeBody($this->requestAt($history, 1));
        $this->assertSame(['f'], $body['keys']);
        $this->assertSame('user-9', $body['user_id']);
        $this->assertSame(['plan' => 'pro'], $body['attributes']);
    }

    // ── WIF session lifecycle ─────────────────────────────────────────────────

    private function exchangeBody(string $token = 'jwt-1', int $expiresIn = 3600): string
    {
        return json_encode([
            'session_token' => $token,
            'token_type' => 'Bearer',
            'expires_in' => $expiresIn,
            'service_kind' => 'backend',
        ], JSON_THROW_ON_ERROR);
    }

    private function wifConfig(string $apiKey = '', int $ttl = 0): NexusConfig
    {
        return new NexusConfig(
            baseUrl: 'https://test.westyx.dev',
            apiKey: $apiKey,
            ttl: $ttl,
            wif: new WifConfig(
                provider: WifProvider::KUBERNETES,
                credentialSource: CallableWifCredentialSource::oidc(static fn (): string => 'oidc'),
            ),
        );
    }

    public function testTheSessionTokenIsExchangedAndUsedAsBearerAuth(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody()),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        $client = NexusClient::create($this->wifConfig(ttl: 60), $http);

        $this->assertSame('localhost', $client->getConfig('db_host'));
        $this->assertSame('Bearer jwt-1', $this->requestAt($history, 1)->getHeaderLine('Authorization'));
        $this->assertFalse($this->requestAt($history, 1)->hasHeader('X-Nexus-API-Key'));
    }

    public function testARejectedExchangeReportsTheStatusAndNothingElse(): void
    {
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('nexus: WIF token exchange rejected (HTTP 401)');

        NexusClient::create(
            $this->wifConfig(),
            $this->mockHttp([$this->jsonResponse(401, '{"error":"invalid_token","detail":"secret detail"}')]),
        );
    }

    public function testASyncRedirectIsRefusedNotFollowed(): void
    {
        // A Nexus endpoint never redirects, and the request carries the API key,
        // so a 3xx must be an error, never followed to a server-chosen host.
        $this->expectException(NexusException::class);

        NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $this->mockHttp([$this->jsonResponse(302, '{}', ['Location' => 'https://evil.example/'])]),
        );
    }

    public function testAnExchangeWithoutASessionTokenIsRejected(): void
    {
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('returned no session_token');

        NexusClient::create(
            $this->wifConfig(),
            $this->mockHttp([$this->jsonResponse(200, '{"expires_in":3600}')]),
        );
    }

    /**
     * A missing or non-positive expires_in would put the expiry in the past and
     * drive a fresh exchange before every single request.
     */
    public function testANonPositiveExpiryIsClampedInsteadOfCausingARefreshStorm(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody(expiresIn: 0)),
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        $client = NexusClient::create($this->wifConfig(), $http);
        $client->getConfig('db_host');

        // Three requests: one exchange and two syncs. A fourth would mean the
        // session was treated as already expired.
        $this->assertCount(3, $history);
    }

    /**
     * A read refreshes an expired session before syncing - reads, not only
     * writes, keep the session alive.
     */
    public function testAReadTransparentlyRefreshesAnExpiredSession(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody('jwt-1')),
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(200, $this->exchangeBody('jwt-2')),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        $client = NexusClient::create($this->wifConfig(), $http);
        $this->advanceClock($client, 4000);
        $client->getConfig('db_host');

        $this->assertCount(4, $history);
        $this->assertStringContainsString('/v1/auth/token-exchange', (string) $this->requestAt($history, 2)->getUri());
        $this->assertSame('Bearer jwt-2', $this->requestAt($history, 3)->getHeaderLine('Authorization'));
    }

    /**
     * Fail closed. A WIF-only client whose session cannot be renewed must not
     * fall back to sending an empty API-key header - which the backend would
     * reject anyway, but as an authentication error rather than as the expired
     * session it actually is.
     */
    public function testAWifOnlyClientFailsClosedWhenTheRefreshFails(): void
    {
        $client = NexusClient::create(
            $this->wifConfig(),
            $this->mockHttp([
                $this->jsonResponse(200, $this->exchangeBody()),
                $this->jsonResponse(200, $this->syncBody()),
                $this->jsonResponse(401, '{"error":"invalid_token"}'),
            ]),
        );

        $this->advanceClock($client, 4000);
        $this->expectException(NexusSessionExpiredException::class);
        $client->getConfig('db_host');
    }

    /**
     * The documented exception: an API key explicitly configured alongside WIF
     * is used when a refresh fails.
     */
    public function testAnExplicitApiKeyIsTheDocumentedFallback(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody()),
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(401, '{}'),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        $client = NexusClient::create($this->wifConfig(apiKey: 'wxs_fallback'), $http);
        $this->advanceClock($client, 4000);
        $client->getConfig('db_host');

        $recovery = $this->requestAt($history, 3);
        $this->assertSame('wxs_fallback', $recovery->getHeaderLine('X-Nexus-API-Key'));
        $this->assertFalse($recovery->hasHeader('Authorization'));
    }

    // ── Provider token sources ────────────────────────────────────────────────

    public function testTheAzureFederatedTokenFileIsReadVerbatim(): void
    {
        $file = (string) tempnam(sys_get_temp_dir(), 'wif-azure-fed');
        file_put_contents($file, "  azure-federated-jwt\n");
        putenv("AZURE_FEDERATED_TOKEN_FILE={$file}");

        try {
            $this->assertSame('azure-federated-jwt', WifProvider::AZURE->fetchToken($this->wifContext()));
        } finally {
            @unlink($file);
            putenv('AZURE_FEDERATED_TOKEN_FILE');
        }
    }

    public function testTheAzureFederatedTokenReachesTheExchangeUnchanged(): void
    {
        $file = (string) tempnam(sys_get_temp_dir(), 'wif-azure-fed');
        file_put_contents($file, 'azure-federated-jwt');
        putenv("AZURE_FEDERATED_TOKEN_FILE={$file}");

        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody('azure-session')),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        try {
            $client = NexusClient::create(
                new NexusConfig(
                    baseUrl: 'https://test.westyx.dev',
                    apiKey: '',
                    ttl: 60,
                    wif: new WifConfig(provider: WifProvider::AZURE),
                ),
                $http,
            );
            $this->assertSame('localhost', $client->getConfig('db_host'));

            $body = $this->decodeBody($this->requestAt($history, 0));
            $this->assertSame('azure-federated-jwt', $body['oidc_token']);
        } finally {
            @unlink($file);
            putenv('AZURE_FEDERATED_TOKEN_FILE');
        }
    }

    public function testTheAwsIamProviderPostsASignedStsRequest(): void
    {
        putenv('AWS_ACCESS_KEY_ID=AKIDEXAMPLE');
        putenv('AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY');
        putenv('AWS_SESSION_TOKEN');
        putenv('AWS_REGION=eu-central-1');

        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->exchangeBody('aws-iam-session')),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        try {
            $client = NexusClient::create(
                new NexusConfig(
                    baseUrl: 'https://ultra-mountain-sisrp.westyx.dev',
                    apiKey: '',
                    ttl: 60,
                    wif: new WifConfig(provider: WifProvider::AWS_IAM, awsRegion: 'eu-central-1'),
                ),
                $http,
            );
            $this->assertSame('localhost', $client->getConfig('db_host'));

            $body = $this->decodeBody($this->requestAt($history, 0));
            $this->assertSame('aws_iam', $body['provider']);
            $sts = $body['aws_sts_request'];
            self::assertIsArray($sts);
            $this->assertSame('Action=GetCallerIdentity&Version=2011-06-15', $sts['body']);

            self::assertIsArray($sts['headers']);
            $headers = array_change_key_case($sts['headers'], CASE_LOWER);
            $this->assertSame('sts.eu-central-1.amazonaws.com', $headers['host']);
            // The server-id signed in must be the base URL host, which is what
            // binds a captured request to this one service.
            $this->assertSame('ultra-mountain-sisrp.westyx.dev', $headers['x-nexus-server-id']);
            $authorization = $headers['authorization'];
            self::assertIsString($authorization);
            $this->assertStringStartsWith('AWS4-HMAC-SHA256 ', $authorization);
        } finally {
            putenv('AWS_ACCESS_KEY_ID');
            putenv('AWS_SECRET_ACCESS_KEY');
            putenv('AWS_REGION');
        }
    }

    // ── Reconnect schedule resolution ─────────────────────────────────────────

    /** @return non-empty-list<int> */
    private function scheduleOf(NexusClient $client): array
    {
        $ref = new \ReflectionProperty(NexusClient::class, 'pollingSchedule');
        /** @var non-empty-list<int> $schedule */
        $schedule = $ref->getValue($client);

        return $schedule;
    }

    /**
     * @param int|int[]|null $cooldown
     */
    private function clientWithCooldown(int|array|null $cooldown): NexusClient
    {
        return NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                apiKey: 'wxs_test',
                sseReconnectCooldown: $cooldown,
            ),
            $this->mockHttp([$this->jsonResponse(200, $this->syncBody())]),
        );
    }

    public function testTheDefaultScheduleBacksOffToAnHour(): void
    {
        $this->assertSame([300, 600, 1200, 2400, 3600], $this->scheduleOf($this->skClient()));
    }

    public function testAnIntCooldownBecomesAFixedSchedule(): void
    {
        $this->assertSame([900], $this->scheduleOf($this->clientWithCooldown(15)));
    }

    public function testAnArrayCooldownIsConvertedToSeconds(): void
    {
        $this->assertSame([120, 300, 600], $this->scheduleOf($this->clientWithCooldown([2, 5, 10])));
    }

    public function testTheScheduleClampsToItsLastSlot(): void
    {
        $ref = new \ReflectionMethod(NexusClient::class, 'pollingScheduleAt');

        $schedule = [300, 600, 1200];
        $this->assertSame(300, $ref->invoke(null, $schedule, 0));
        $this->assertSame(1200, $ref->invoke(null, $schedule, 2));
        $this->assertSame(1200, $ref->invoke(null, $schedule, 100));
    }
}
