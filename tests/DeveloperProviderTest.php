<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\Exceptions\NexusDeveloperCredentialsException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\FakeMetadataClient;
use WestyxNexus\Tests\Support\RequestRecorder;
use WestyxNexus\WifConfig;
use WestyxNexus\WifProvider;

/**
 * The developer provider, driven through the public client factory.
 *
 * No internal seam is needed: the credentials directory is derived from the
 * environment by the same rules Go's os.UserConfigDir follows, and the suite
 * already controls the environment. That also exercises the path resolution,
 * which an injected directory would skip.
 */
final class DeveloperProviderTest extends ClientTestCase
{
    private const BASE_URL = 'https://test.westyx.dev';

    private string $configHome;

    private ?string $savedXdg = null;

    private ?string $savedHome = null;

    protected function setUp(): void
    {
        parent::setUp();
        $xdg = getenv('XDG_CONFIG_HOME');
        $home = getenv('HOME');
        $this->savedXdg = is_string($xdg) ? $xdg : null;
        $this->savedHome = is_string($home) ? $home : null;

        $this->configHome = sys_get_temp_dir() . '/nexus-devprov-' . uniqid();
        mkdir($this->configHome . '/westyx', 0o700, true);
        putenv("XDG_CONFIG_HOME={$this->configHome}");
        putenv("HOME={$this->configHome}");
        putenv('WESTYX_DEV_TOKEN');
        putenv('AWS_WEB_IDENTITY_TOKEN_FILE');
        putenv('AZURE_FEDERATED_TOKEN_FILE');
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        @unlink($this->configHome . '/westyx/dev-credentials.json');
        @rmdir($this->configHome . '/westyx');
        @rmdir($this->configHome);
        putenv($this->savedXdg === null ? 'XDG_CONFIG_HOME' : "XDG_CONFIG_HOME={$this->savedXdg}");
        putenv($this->savedHome === null ? 'HOME' : "HOME={$this->savedHome}");
        putenv('WESTYX_DEV_TOKEN');
        putenv(NexusConfig::SERVICE_ENDPOINT_ENV);
    }

    private function writeCredentials(string $token, int $expiresInSeconds): void
    {
        $document = json_encode([
            'version' => 1,
            'credentials' => [[
                'service_id' => 'svc-1',
                'service_name' => 'my-backend-api',
                'tenant_id' => '',
                'project_id' => '',
                'endpoint' => self::BASE_URL,
                'token' => $token,
                'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + $expiresInSeconds),
                'environments' => null,
            ]],
        ], JSON_THROW_ON_ERROR);

        $path = $this->configHome . '/westyx/dev-credentials.json';
        file_put_contents($path, $document);
        chmod($path, 0o600);
    }

    private function config(WifProvider $provider = WifProvider::DEVELOPER): NexusConfig
    {
        return new NexusConfig(
            baseUrl: self::BASE_URL,
            ttl: 0,
            wif: new WifConfig(provider: $provider),
        );
    }

    /** The CLI performed the exchange, so the SDK must not post to /v1/auth/token-exchange at all. */
    public function testNoTokenExchangeHappensAndTheFileTokenIsTheBearer(): void
    {
        $this->writeCredentials('developer-session-jwt', 3600);
        $history = new RequestRecorder();
        // One response only: a second would mean an exchange was attempted.
        $http = $this->mockHttpWithHistory([$this->jsonResponse(200, $this->syncBody())], $history);

        NexusClient::create($this->config(), $http);

        $first = $this->requestAt($history, 0);
        self::assertSame('/v1/sync', $first->getUri()->getPath());
        self::assertSame('Bearer developer-session-jwt', $first->getHeaderLine('Authorization'));
        self::assertFalse($first->hasHeader('X-Nexus-API-Key'));
    }

    public function testAnEndpointFromTheEnvironmentFindsTheSameCredential(): void
    {
        $this->writeCredentials('developer-session-jwt', 3600);
        putenv(NexusConfig::SERVICE_ENDPOINT_ENV . '= ' . self::BASE_URL . '/ ');
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([$this->jsonResponse(200, $this->syncBody())], $history);

        NexusClient::create(new NexusConfig(ttl: 0, wif: new WifConfig(provider: WifProvider::DEVELOPER)), $http);

        self::assertSame('Bearer developer-session-jwt', $this->requestAt($history, 0)->getHeaderLine('Authorization'));
    }

    /**
     * The source is re-consulted on every session refresh rather than cached at
     * construction, which is what makes re-running `westyx dev setup` in another
     * terminal repair a process that is already running.
     */
    public function testTheCredentialIsReReadOnEveryRefreshRatherThanCached(): void
    {
        $this->writeCredentials('first-token', 7200);
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(200, $this->syncBody()),
        ], $history);

        $client = NexusClient::create($this->config(), $http);
        self::assertSame('Bearer first-token', $this->requestAt($history, 0)->getHeaderLine('Authorization'));

        $this->writeCredentials('second-token', 7200);
        $client->refreshSession();
        $client->sync();

        self::assertSame('Bearer second-token', $this->requestAt($history, 1)->getHeaderLine('Authorization'));
    }

    /** The actionable message ("run westyx dev setup") must survive the fail-closed path. */
    public function testAnExpiredCredentialFailsClosedWithTheRenewCommand(): void
    {
        $this->writeCredentials('stale-token', -60);

        try {
            NexusClient::create($this->config(), $this->mockHttp([]));
            self::fail('expected the expired developer credential to surface');
        } catch (NexusDeveloperCredentialsException $e) {
            self::assertStringContainsString('westyx dev setup --service=my-backend-api', $e->getMessage());
        }
    }

    public function testAMissingCredentialNamesTheFileAndTheCommand(): void
    {
        try {
            NexusClient::create($this->config(), $this->mockHttp([]));
            self::fail('expected the missing developer credential to surface');
        } catch (\Throwable $e) {
            self::assertStringContainsString('westyx dev setup', $e->getMessage());
        }
    }

    public function testTheEnvironmentTokenIsUsedWithNoFilePresent(): void
    {
        putenv('WESTYX_DEV_TOKEN=env-session-jwt');
        $history = new RequestRecorder();
        $http = $this->mockHttpWithHistory([$this->jsonResponse(200, $this->syncBody())], $history);

        NexusClient::create($this->config(), $http);

        self::assertSame('Bearer env-session-jwt', $this->requestAt($history, 0)->getHeaderLine('Authorization'));
    }

    // ── ordering: a cloud credential always wins ──────────────────────────────

    public function testAutoDetectReachesDeveloperWhenNoCloudSignalIsPresent(): void
    {
        $this->writeCredentials('developer-session-jwt', 3600);

        self::assertSame(
            WifProvider::DEVELOPER,
            WifProvider::detect($this->wifContext(baseUrl: self::BASE_URL)),
        );
    }

    public function testEveryCloudSignalOutranksAPresentDeveloperCredential(): void
    {
        $this->writeCredentials('developer-session-jwt', 3600);
        $context = $this->wifContext(
            baseUrl: self::BASE_URL,
            metadata: new FakeMetadataClient(['metadata.google.internal' => [200, 'ok', ['Metadata-Flavor' => 'Google']]]),
        );

        // The security-relevant direction: on a real cloud host the workload's
        // own credential must beat one that happens to be on the machine.
        self::assertSame(WifProvider::GCP, WifProvider::detect($context));
    }

    public function testTheAzureFileOutranksAPresentDeveloperCredential(): void
    {
        $this->writeCredentials('developer-session-jwt', 3600);
        $file = (string) tempnam(sys_get_temp_dir(), 'wif-azure');

        try {
            putenv("AZURE_FEDERATED_TOKEN_FILE={$file}");
            self::assertSame(
                WifProvider::AZURE,
                WifProvider::detect($this->wifContext(baseUrl: self::BASE_URL)),
            );
        } finally {
            @unlink($file);
            putenv('AZURE_FEDERATED_TOKEN_FILE');
        }
    }
}
