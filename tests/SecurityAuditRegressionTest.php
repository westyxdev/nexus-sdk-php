<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Config\Repository;
use OpenFeature\implementation\flags\Attributes;
use OpenFeature\implementation\flags\EvaluationContext;
use OpenFeature\interfaces\provider\ErrorCode;
use OpenFeature\interfaces\provider\Reason;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Client\ClientInterface;
use WestyxNexus\AwsIamExchange;
use WestyxNexus\Cache;
use WestyxNexus\CallableWifCredentialSource;
use WestyxNexus\DevCredentials;
use WestyxNexus\Exceptions\NexusDeveloperCredentialsException;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Exceptions\NexusNotFoundException;
use WestyxNexus\Exceptions\NexusServiceKindMismatchException;
use WestyxNexus\Exceptions\NexusServiceLockedException;
use WestyxNexus\Exceptions\NexusSessionExpiredException;
use WestyxNexus\Exceptions\NexusTenantDeletedException;
use WestyxNexus\Exceptions\NexusTokenSourceException;
use WestyxNexus\Exceptions\NexusUnauthorizedException;
use WestyxNexus\Http\BodyReader;
use WestyxNexus\Http\MetadataClient;
use WestyxNexus\Http\ResponseMapper;
use WestyxNexus\Http\Transport;
use WestyxNexus\Laravel\NexusServiceProvider;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\OpenFeature\NexusProvider;
use WestyxNexus\OpenFeature\NexusProviderOptions;
use WestyxNexus\OpenFeature\NexusProviderOptionsException;
use WestyxNexus\OpenFeature\TargetingMemo;
use WestyxNexus\SecretFileStore;
use WestyxNexus\Support\AttributeValidator;
use WestyxNexus\Support\SdkVersion;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\FakeSseTransport;
use WestyxNexus\Tests\Support\RequestRecorder;
use WestyxNexus\Tests\Support\StopStreaming;
use WestyxNexus\Tests\Support\TestApplication;
use WestyxNexus\WifConfig;
use WestyxNexus\WifCredential;
use WestyxNexus\WifProvider;

/**
 * Targeted regression suite for the PHP SDK Security Audit 2611 milestone
 * (#204, #205, #206, #207, #208, #209, #211, #269).
 */
final class SecurityAuditRegressionTest extends ClientTestCase
{
    // ── #204: Trace redaction, WifCredential var_export, SecretFileStore, clone/unserialize ──

    public function testNetworkExceptionInTransportSendNeverLeaksApiKeyOrSecretBody(): void
    {
        $apiKey = 'wxs_transport_trace_api_key_secret';
        $secretVal = 'super-sensitive-plaintext-secret-body';

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: $apiKey),
            $this->mockHttp([
                $this->jsonResponse(200, $this->syncBody()),
                new ConnectException('network down', new Request('POST', '/v1/secrets')),
            ]),
        );

        try {
            $client->setSecret('DB_PASS', $secretVal);
            self::fail('expected network exception');
        } catch (\Throwable $e) {
            $dumped = self::flattenTrace($e);
            self::assertStringNotContainsString($apiKey, $dumped);
            self::assertStringNotContainsString($secretVal, $dumped);
            self::assertStringNotContainsString($apiKey, $e->getTraceAsString());
            self::assertStringNotContainsString($secretVal, $e->getTraceAsString());
        }
    }

    public function testWifCredentialVarExportNeverLeaksTokensOrPayloads(): void
    {
        $oidc = WifCredential::oidcToken('eyJ-oidc-secret-token');
        $session = WifCredential::sessionToken('eyJ-session-secret-jwt', time() + 3600);
        $aws = WifCredential::exchangePayload(['provider' => 'aws_iam', 'aws_sts_request' => ['headers' => ['Authorization' => 'AWS4-SECRET-SIG']]]);

        self::assertStringNotContainsString('eyJ-oidc-secret-token', var_export($oidc, true));
        self::assertStringNotContainsString('eyJ-session-secret-jwt', var_export($session, true));
        self::assertStringNotContainsString('AWS4-SECRET-SIG', var_export($aws, true));
        self::assertSame(['oidc_token' => 'eyJ-oidc-secret-token'], $oidc->payload());
        self::assertSame('eyJ-session-secret-jwt', $session->token());
    }

    public function testSecretFileStoreUsesNonDeterministicKeyedFilenamesAndCleansDotfiles(): void
    {
        $first = new SecretFileStore();
        $second = new SecretFileStore();

        $first->sync(['DB_PASSWORD' => ['type' => 'file', 'value' => 'secret-v1']]);
        $second->sync(['DB_PASSWORD' => ['type' => 'file', 'value' => 'secret-v1']]);

        $path1 = (string) $first->path('DB_PASSWORD');
        $path2 = (string) $second->path('DB_PASSWORD');

        // Basenames must differ across stores (keyed HMAC, not unsalted sha256(key)).
        self::assertNotSame(basename($path1), basename($path2));
        self::assertNotSame(substr(hash('sha256', 'DB_PASSWORD'), 0, 32), basename($path1));

        // Atomic replacement updates content in place with mode 0600.
        $first->sync(['DB_PASSWORD' => ['type' => 'file', 'value' => 'secret-v2']]);
        self::assertSame('secret-v2', file_get_contents($path1));
        clearstatcache(true, $path1);
        self::assertSame(0o600, fileperms($path1) & 0o777);

        // Plant a leftover dotfile inside the private directory and confirm cleanup removes it too.
        $dir = dirname($path1);
        file_put_contents($dir . '/.tmp-leftover', 'junk');
        $first->cleanup();
        self::assertDirectoryDoesNotExist($dir);

        $second->cleanup();
    }

    public function testWeakMapBackedHoldersRejectCloneAndUnserialize(): void
    {
        $config = new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test');
        $client = $this->skClient();
        $cache = new Cache(60);
        $transport = Transport::discover('https://test.westyx.dev', $this->mockHttp([]));
        $metadata = new MetadataClient();
        $cred = WifCredential::oidcToken('tok');
        $store = new SecretFileStore();

        /** @var list<object> $holders */
        $holders = [$config, $client, $cache, $transport, $metadata, $cred, $store];
        foreach ($holders as $obj) {
            try {
                $cloned = clone $obj;
                unset($cloned);
                self::fail(get_class($obj) . ' must reject clone');
            } catch (\Throwable $e) {
                self::assertInstanceOf(\LogicException::class, $e);
            }

            $serialized = serialize($obj);

            try {
                unserialize($serialized);
                self::fail(get_class($obj) . ' must reject unserialize');
            } catch (\Throwable $e) {
                self::assertInstanceOf(\LogicException::class, $e);
            }
        }
    }

    // ── #205: evaluateAb JSON shape, WIF keyType, service_kind preservation ──

    public function testEvaluateAbEncodesEmptyAttributesAsJsonObjectAndNormalizesKeys(): void
    {
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(200, '{"results":{"flag_a":true,"flag_bad":"false"}}'),
        ], $history);

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $http,
        );

        // Non-sequential array keys from array_filter().
        $keys = array_filter(['drop', 'flag_a'], static fn (string $k): bool => $k !== 'drop');
        $res = $client->evaluateAb($keys, 'user-1');

        // Strict bool filtering drops string "false".
        self::assertSame(['flag_a' => true], $res);

        $rawBody = (string) $this->requestAt($history, 1)->getBody();
        self::assertSame('{"keys":["flag_a"],"user_id":"user-1","attributes":{}}', $rawBody);
    }

    public function testWifPreservesServiceKindFromTokenExchangeAcrossSyncWithoutServiceKind(): void
    {
        $syncWithoutServiceKind = json_encode([
            'synced_at' => '2026-06-01T10:00:00Z',
            'key_type' => 'wif',
            'configs' => [],
            'flags' => [],
            'secrets' => [],
        ], JSON_THROW_ON_ERROR);

        $client = NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                wif: new WifConfig(
                    provider: WifProvider::KUBERNETES,
                    credentialSource: CallableWifCredentialSource::oidc(static fn (): string => 'oidc-jwt'),
                ),
            ),
            $this->mockHttp([
                $this->jsonResponse(200, '{"session_token":"sess-1","expires_in":3600,"service_kind":"frontend"}'),
                $this->jsonResponse(200, $syncWithoutServiceKind),
            ]),
        );

        self::assertSame('wif', $client->getKeyType());
        $this->expectException(NexusServiceKindMismatchException::class);
        $client->getSecret('DB_PASS');
    }

    // ── #206: OpenFeature TargetingMemo, float overflow, NaN/Inf, generation invalidation, fail-closed ──

    public function testTargetingMemoIsolatesAttributesAndEvictsInFifoOrder(): void
    {
        $memo = new TargetingMemo(30.0, 2);
        $memo->put('user-1', ['beta' => true], ['plan' => 'pro']);
        $memo->put('user-1', ['beta' => false], ['plan' => 'free']);

        self::assertTrue($memo->get('user-1', 'beta', ['plan' => 'pro']));
        self::assertFalse($memo->get('user-1', 'beta', ['plan' => 'free']));
        self::assertNull($memo->get('user-1', 'beta', ['plan' => 'enterprise']));

        // Inserting a 3rd entry evicts the oldest ('plan' => 'pro') in O(1).
        $memo->put('user-2', ['beta' => true], ['plan' => 'pro']);
        self::assertSame(2, $memo->size());
        self::assertNull($memo->get('user-1', 'beta', ['plan' => 'pro']));
        self::assertFalse($memo->get('user-1', 'beta', ['plan' => 'free']));
    }

    /**
     * @return iterable<string, array{float}>
     */
    public static function outOfRangeFloats(): iterable
    {
        yield '2^63' => [9223372036854775808.0];
        yield '1e20' => [1e20];
        yield '-1e20' => [-1e20];
    }

    #[DataProvider('outOfRangeFloats')]
    public function testOpenFeatureResolveIntegerRejectsOutOfRangeFloats(float $huge): void
    {
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $this->mockHttp([$this->jsonResponse(200, $this->syncBody(['configs' => ['big' => ['value' => $huge]]]))]),
        );
        $provider = new NexusProvider($client);

        $details = $provider->resolveIntegerValue('big', 7);
        self::assertSame(7, $details->getValue());
        self::assertSame(Reason::ERROR, $details->getReason());
        self::assertSame(ErrorCode::TYPE_MISMATCH()->getValue(), $details->getError()?->getResolutionErrorCode()->getValue());
    }

    /**
     * @return iterable<string, array{array<string, float|int>}>
     */
    public static function nonFiniteProviderOptions(): iterable
    {
        yield 'NAN ttl' => [['targetingTtl' => NAN]];
        yield 'INF ttl' => [['targetingTtl' => INF]];
        yield 'NAN suppression' => [['addonSuppression' => NAN]];
        yield 'INF suppression' => [['addonSuppression' => INF]];
    }

    /**
     * @param array<string, float|int> $args
     */
    #[DataProvider('nonFiniteProviderOptions')]
    public function testNexusProviderOptionsRejectsNanAndInf(array $args): void
    {
        $this->expectException(NexusProviderOptionsException::class);
        new NexusProviderOptions(...$args);
    }

    public function testOpenFeatureClearsMemoOnSnapshotUpdateAndPropagatesFailClosed401(): void
    {
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 300),
            $this->mockHttp([
                $this->jsonResponse(200, $this->syncBody(['flags' => ['beta' => ['is_active' => false]]])),
                $this->jsonResponse(200, '{"results":{"beta":true}}'),
                $this->jsonResponse(200, $this->syncBody(['flags' => ['beta' => ['is_active' => false]]])),
                $this->jsonResponse(401, '{}'),
            ]),
        );
        $provider = new NexusProvider($client);
        $ctx = new EvaluationContext('user-1', new Attributes(['plan' => 'pro']));

        $first = $provider->resolveBooleanValue('beta', false, $ctx);
        self::assertTrue($first->getValue());
        self::assertSame(Reason::TARGETING_MATCH, $first->getReason());

        // Cached hit before snapshot changes.
        $cached = $provider->resolveBooleanValue('beta', false, $ctx);
        self::assertTrue($cached->getValue());
        self::assertSame('CACHED', $cached->getReason());

        // A fresh sync bumps snapshotGeneration, which clears TargetingMemo on the next read
        // and propagates the fail-closed 401 from evaluateAb instead of serving STALE.
        $client->sync();
        $this->expectException(NexusUnauthorizedException::class);
        $provider->resolveBooleanValue('beta', false, $ctx);
    }

    // ── #207: Quarantine clamp, 410 tenant_deleted, terminal stream errors, ETag clear, Retry-After ──

    public function testConnectStreamRejectsInvalidMaxErrors(): void
    {
        $client = $this->skClient();
        $this->expectException(\InvalidArgumentException::class);
        $client->connectStream(0);
    }

    public function testQuarantineDelayIsClampedToOneHour(): void
    {
        $sleeps = [];
        $body = json_encode([
            'error' => 'quarantined',
            'reason' => 'abuse',
            'expires_at' => '2099-01-01T00:00:00Z',
        ], JSON_THROW_ON_ERROR);

        $transport = new FakeSseTransport([['status' => 429, 'body' => $body]]);
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $this->mockHttp([$this->jsonResponse(200, $this->syncBody())]),
            null,
            null,
            $transport,
        );
        $this->captureSleeps($client, $sleeps);

        try {
            $client->connectStream();
        } catch (\Throwable $e) {
            self::assertInstanceOf(StopStreaming::class, $e);
        }

        self::assertSame([3600], $sleeps);
    }

    /**
     * @return iterable<string, array{array{status?: int, body?: string, throw?: \Throwable}, class-string<\Throwable>}>
     */
    public static function terminalStreamEpisodes(): iterable
    {
        yield '404 not found' => [['status' => 404, 'body' => '{}'], NexusNotFoundException::class];
        yield '410 tenant deleted' => [['status' => 410, 'body' => '{"error":"tenant_deleted"}'], NexusTenantDeletedException::class];
        yield 'session expired' => [['throw' => new NexusSessionExpiredException()], NexusSessionExpiredException::class];
        yield 'token source error' => [['throw' => new NexusTokenSourceException(new \RuntimeException('boom'))], NexusTokenSourceException::class];
    }

    /**
     * @param array{status?: int, body?: string, throw?: \Throwable} $episode
     * @param class-string<\Throwable>                               $expected
     */
    #[DataProvider('terminalStreamEpisodes')]
    public function testConnectStreamExitsImmediatelyOnTerminalErrors(array $episode, string $expected): void
    {
        $transport = new FakeSseTransport([$episode]);
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $this->mockHttp([$this->jsonResponse(200, $this->syncBody())]),
            null,
            null,
            $transport,
        );

        $this->expectException($expected);
        $client->connectStream();
    }

    public function test410TenantDeletedIsFailClosedInCacheOrSync(): void
    {
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 0),
            $this->mockHttp([
                $this->jsonResponse(200, $this->syncBody()),
                $this->jsonResponse(410, '{"error":"tenant_deleted"}'),
            ]),
        );

        $this->expectException(NexusTenantDeletedException::class);
        $client->getConfig('db_host');
    }

    public function testRetryAfterSupportsFutureHttpDateAndClampsHugeIntegers(): void
    {
        $futureDate = gmdate('D, d M Y H:i:s', time() + 120) . ' GMT';
        $fromDate = ResponseMapper::retryAfter(new Response(429, ['Retry-After' => $futureDate]));
        self::assertNotNull($fromDate);
        self::assertGreaterThan(60, $fromDate);
        self::assertLessThanOrEqual(120, $fromDate);

        $huge = ResponseMapper::retryAfter(new Response(429, ['Retry-After' => '999999999999999999999']));
        self::assertSame(ResponseMapper::MAX_RETRY_AFTER_SECONDS, $huge);
    }

    public function testSyncClearsStoredEtagWhen200ResponseOmitsEtag(): void
    {
        $history = new RequestRecorder();
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 0),
            $this->mockHttpWithHistory([
                $this->jsonResponse(200, $this->syncBody(), ['ETag' => '"v1"']),
                $this->jsonResponse(200, $this->syncBody()), // no ETag header
                $this->jsonResponse(200, $this->syncBody()),
            ], $history),
        );

        $client->sync();
        $client->sync();

        self::assertSame('"v1"', $this->requestAt($history, 1)->getHeaderLine('If-None-Match'));
        self::assertSame('', $this->requestAt($history, 2)->getHeaderLine('If-None-Match'));
    }

    // ── #208: AwsIamExchange region validation, DevCredentials sanitization, WIF 423/401 ──

    public function testAwsIamExchangeRejectsInvalidRegion(): void
    {
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('invalid AWS region');

        AwsIamExchange::create(
            new WifConfig(provider: WifProvider::AWS_IAM, awsRegion: 'us-east-1.evil.com'),
            'test.westyx.dev',
        );
    }

    public function testDevCredentialsSanitizesMaliciousServiceNameInExpiredMessage(): void
    {
        $dir = sys_get_temp_dir() . '/nexus-dev-sanitize-' . bin2hex(random_bytes(6));
        mkdir($dir, 0o700, true);
        $file = $dir . '/dev-credentials.json';
        file_put_contents($file, json_encode([
            'version' => 1,
            'credentials' => [[
                'endpoint' => 'https://test.westyx.dev',
                'service_name' => 'svc; rm -rf /',
                'token' => 'expired-jwt',
                'expires_at' => '2020-01-01T00:00:00Z',
            ]],
        ], JSON_THROW_ON_ERROR));

        try {
            $creds = new DevCredentials($dir);

            try {
                $creds->credentialFor('https://test.westyx.dev', time());
                self::fail('expected expired credentials exception');
            } catch (NexusDeveloperCredentialsException $e) {
                self::assertStringNotContainsString('rm -rf', $e->getMessage());
                self::assertStringNotContainsString('--service=', $e->getMessage());
            }
        } finally {
            @unlink($file);
            @rmdir($dir);
        }
    }

    public function testWifAfterFailedRefreshPropagates423LockedEvenWhileSessionIsValid(): void
    {
        $client = NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                ttl: 0,
                wif: new WifConfig(
                    provider: WifProvider::KUBERNETES,
                    credentialSource: CallableWifCredentialSource::oidc(static fn (): string => 'oidc'),
                ),
            ),
            $this->mockHttp([
                $this->jsonResponse(200, '{"session_token":"jwt-1","expires_in":3600}'),
                $this->jsonResponse(200, $this->syncBody()),
                $this->jsonResponse(423, '{"error":"service_locked"}'),
            ]),
        );

        // Inside the 60s refresh window, session still valid: 423 must NOT be swallowed.
        $this->advanceClock($client, 3570);
        $this->expectException(NexusServiceLockedException::class);
        $client->sync();
    }

    public function testApi401InvalidatesCachedWifSessionToken(): void
    {
        $history = new RequestRecorder();
        $client = NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                ttl: 0,
                wif: new WifConfig(
                    provider: WifProvider::KUBERNETES,
                    credentialSource: CallableWifCredentialSource::oidc(static fn (): string => 'oidc'),
                ),
            ),
            $this->mockHttpWithHistory([
                $this->jsonResponse(200, '{"session_token":"jwt-revoked","expires_in":3600}'),
                $this->jsonResponse(200, $this->syncBody()),
                $this->jsonResponse(401, '{}'),
                $this->jsonResponse(200, '{"session_token":"jwt-fresh","expires_in":3600}'),
                $this->jsonResponse(200, $this->syncBody()),
            ], $history),
        );

        try {
            $client->sync();
            self::fail('expected 401');
        } catch (NexusUnauthorizedException) {
            // Expected: cached session token must be invalidated.
        }

        $client->sync();
        self::assertSame('Bearer jwt-fresh', $this->requestAt($history, 4)->getHeaderLine('Authorization'));
    }

    // ── #209: URL parser-confusion bypass, API key validation, Laravel hardening ──

    /**
     * @return iterable<string, array{string}>
     */
    public static function unsafeBaseUrls(): iterable
    {
        yield 'backslash authority confusion' => ['http://evil.com\@127.0.0.1'];
        yield 'embedded userinfo' => ['https://user:pass@test.westyx.dev'];
        yield 'query string' => ['https://test.westyx.dev?foo=bar'];
        yield 'fragment' => ['https://test.westyx.dev#frag'];
        yield 'crlf injection' => ["https://test.westyx.dev\r\nX-Evil: 1"];
    }

    #[DataProvider('unsafeBaseUrls')]
    public function testNexusConfigRejectsUnsafeBaseUrls(string $url): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new NexusConfig(baseUrl: $url, apiKey: 'wxs_test');
    }

    public function testNexusConfigTrimsBaseUrlAndAllowsUppercaseLocalhost(): void
    {
        $cfg = new NexusConfig(baseUrl: '  http://LOCALHOST:8080  ', apiKey: 'wxs_test');
        self::assertSame('http://LOCALHOST:8080', $cfg->baseUrl);
    }

    public function testNexusConfigRejectsWhitespaceOrCrlfApiKey(): void
    {
        foreach (['   ', "wxs_test\r\nX-Injected: 1", "wxs_test\0"] as $badKey) {
            try {
                new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: $badKey);
                self::fail('expected InvalidArgumentException');
            } catch (\InvalidArgumentException $e) {
                self::assertStringNotContainsString('X-Injected', $e->getMessage());
            }
        }
    }

    public function testLaravelProviderRejectsNonCredentialSourceClassWithoutInstantiatingIt(): void
    {
        $container = new TestApplication();
        $container->instance('config', new Repository([
            'nexus' => [
                'base_url' => 'https://test.westyx.dev',
                'api_key' => '',
                'wif' => [
                    'enabled' => true,
                    'credential_source' => \stdClass::class,
                ],
            ],
        ]));
        $container->instance(ClientInterface::class, $this->mockHttp([]));

        $provider = new NexusServiceProvider($container);
        $provider->register();

        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('wif.credential_source must implement');
        $container->make(NexusClient::class);
    }

    public function testLaravelProviderRejectsInvalidTtlAndReconnectCooldown(): void
    {
        foreach ([
            ['ttl' => 'abc', 'expected' => 'nexus.ttl must be an integer'],
            ['sse' => ['reconnect_cooldown' => 'invalid'], 'expected' => 'nexus.sse.reconnect_cooldown'],
        ] as $case) {
            $cfg = ['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'] + $case;
            unset($cfg['expected']);

            $container = new TestApplication();
            $container->instance('config', new Repository(['nexus' => $cfg]));
            $container->instance(ClientInterface::class, $this->mockHttp([]));

            $provider = new NexusServiceProvider($container);
            $provider->register();

            try {
                $container->make(NexusClient::class);
                self::fail('expected InvalidArgumentException');
            } catch (\Throwable $e) {
                self::assertInstanceOf(\InvalidArgumentException::class, $e);
                self::assertStringContainsString($case['expected'], $e->getMessage());
            }
        }
    }

    // ── #211: AttributeValidator SORT_STRING & BodyReader fail-fast ──

    public function testAttributeValidatorUsesLexicographicSortString(): void
    {
        try {
            // @phpstan-ignore argument.type
            AttributeValidator::validated(['10' => 1, '2' => 2], 'evaluateAb');
            self::fail('expected InvalidArgumentException');
        } catch (\InvalidArgumentException $e) {
            // Under SORT_STRING, '10' precedes '2'; under SORT_REGULAR, '2' precedes '10'.
            self::assertStringContainsString("attribute '10'", $e->getMessage());
        }
    }

    public function testBodyReaderFailsFastOnOversizedKnownStream(): void
    {
        $stream = Utils::streamFor(str_repeat('X', 200));
        $this->expectException(NexusException::class);
        $this->expectExceptionMessage('exceeded the 100 byte limit');
        BodyReader::read($stream, 100, 'test');
    }

    // ── #269: X-Nexus-SDK header on all HTTP requests ──

    public function testSdkHeaderIsSentOnAllHttpEndpoints(): void
    {
        $history = new RequestRecorder();
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $this->mockHttpWithHistory([
                $this->jsonResponse(200, $this->syncBody()),
                $this->jsonResponse(201, '{}'),
                $this->jsonResponse(200, '{"results":{"dark_mode":true}}'),
            ], $history),
        );
        $client->setSecret('K', 'V');
        $client->evaluateAb(['dark_mode'], 'u1');

        $expected = SdkVersion::headerValue();
        self::assertMatchesRegularExpression('#^php/\d+\.\d+\.\d+#', $expected);
        self::assertSame($expected, $this->requestAt($history, 0)->getHeaderLine('X-Nexus-SDK'));
        self::assertSame($expected, $this->requestAt($history, 1)->getHeaderLine('X-Nexus-SDK'));
        self::assertSame($expected, $this->requestAt($history, 2)->getHeaderLine('X-Nexus-SDK'));
    }

    private static function flattenTrace(\Throwable $e): string
    {
        $out = '';
        for ($cur = $e; $cur !== null; $cur = $cur->getPrevious()) {
            foreach ($cur->getTrace() as $frame) {
                foreach ($frame['args'] ?? [] as $arg) {
                    if (is_string($arg)) {
                        $out .= $arg . '|';
                    } elseif (is_array($arg)) {
                        $out .= json_encode($arg) . '|';
                    }
                }
            }
        }

        return $out;
    }
}
