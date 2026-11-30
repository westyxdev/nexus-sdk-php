<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\Laravel;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Illuminate\Config\Repository;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Log\LoggerInterface;
use WestyxNexus\Laravel\NexusServiceProvider;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\CapturingLogger;
use WestyxNexus\Tests\Support\TestApplication;

/**
 * The Laravel integration.
 *
 * A Laravel application should get a working client from installing the
 * package and setting two environment variables - no bootstrapping code, no
 * separate logger configuration, and no second HTTP stack.
 */
class NexusServiceProviderTest extends TestCase
{
    protected function setUp(): void
    {
        putenv(NexusConfig::SERVICE_ENDPOINT_ENV);
        putenv('WESTYX_DEV_TOKEN');
    }

    protected function tearDown(): void
    {
        putenv(NexusConfig::SERVICE_ENDPOINT_ENV);
        putenv('WESTYX_DEV_TOKEN');
    }

    private function syncBody(): string
    {
        return json_encode([
            'key_type' => 'sk',
            'service_kind' => 'backend',
            'configs' => ['db_host' => ['value' => 'localhost']],
            'secrets' => [],
            'flags' => ['dark_mode' => ['is_active' => true]],
        ], JSON_THROW_ON_ERROR);
    }

    private function mockHttp(int $responses = 1): GuzzleClient
    {
        $queue = array_fill(0, $responses, new Response(200, [], $this->syncBody()));

        return new GuzzleClient(['handler' => HandlerStack::create(new MockHandler($queue))]);
    }

    /**
     * @param array<string, mixed> $config
     */
    private function app(array $config = [], ?ClientInterface $http = null): TestApplication
    {
        $container = new TestApplication();
        $container->instance('config', new Repository(['nexus' => $config]));
        if ($http !== null) {
            $container->instance(ClientInterface::class, $http);
        }

        return $container;
    }

    private function register(TestApplication $container): NexusServiceProvider
    {
        $provider = new NexusServiceProvider($container);
        $provider->register();

        return $provider;
    }

    public function testTheClientIsResolvableByClassName(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'], $this->mockHttp());
        $this->register($container);

        $client = $container->make(NexusClient::class);

        $this->assertInstanceOf(NexusClient::class, $client);
        $this->assertSame('localhost', $client->getConfig('db_host'));
    }

    public function testTheClientIsResolvableByTheNexusAlias(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'], $this->mockHttp());
        $this->register($container);

        $this->assertInstanceOf(NexusClient::class, $container->make('nexus'));
    }

    public function testTheClientIsASingleton(): void
    {
        // One queued response: a second construction would exhaust the mock.
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'], $this->mockHttp());
        $this->register($container);

        $this->assertSame($container->make(NexusClient::class), $container->make('nexus'));
    }

    /**
     * Creating a client performs a network round-trip, so registering the
     * provider must not do it - only resolving the binding may.
     */
    public function testRegisteringTheProviderPerformsNoNetworkCall(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'], $this->mockHttp(0));
        $this->register($container);

        $this->assertTrue($container->bound(NexusClient::class));
    }

    public function testTheDefaultsApplyWithoutPublishingTheConfigFile(): void
    {
        $container = new TestApplication();
        $container->instance('config', new Repository([]));
        $container->instance(ClientInterface::class, $this->mockHttp());

        $provider = new NexusServiceProvider($container);
        $provider->register();

        // The package defaults are merged in; only base_url has no default.
        $config = $container->make('config');
        self::assertInstanceOf(Repository::class, $config);
        $this->assertSame(60, $config->get('nexus.ttl'));
        $this->assertNull($config->get('nexus.wif.enabled'));
        $this->assertSame('auto', $config->get('nexus.wif.provider'));
    }

    public function testAMissingBaseUrlIsRejectedWithAnActionableMessage(): void
    {
        $container = $this->app(['api_key' => 'wxs_test'], $this->mockHttp());
        $this->register($container);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('pass it to NexusConfig or set WESTYX_SERVICE_ENDPOINT');
        $container->make(NexusClient::class);
    }

    /** `westyx dev run` supplies the endpoint and a developer session; the application configures nothing. */
    public function testWithNoKeyItBootsFromTheEnvironmentOverWif(): void
    {
        putenv(NexusConfig::SERVICE_ENDPOINT_ENV . '=https://env.westyx.dev');
        putenv('WESTYX_DEV_TOKEN=developer-session-jwt');
        $mock = new MockHandler([new Response(200, [], $this->syncBody())]);
        $container = $this->app(['wif' => ['provider' => 'developer']], new GuzzleClient(['handler' => HandlerStack::create($mock)]));
        $this->register($container);

        $this->assertSame('localhost', $container->make(NexusClient::class)->getConfig('db_host'));
        $request = $mock->getLastRequest();
        self::assertNotNull($request);
        $this->assertSame('env.westyx.dev', $request->getUri()->getHost());
        $this->assertSame('Bearer developer-session-jwt', $request->getHeaderLine('Authorization'));
    }

    public function testAnApiKeyKeepsWifOffWhenItIsNotSet(): void
    {
        $mock = new MockHandler([new Response(200, [], $this->syncBody())]);
        $container = $this->app(
            ['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'],
            new GuzzleClient(['handler' => HandlerStack::create($mock)]),
        );
        $this->register($container);

        $container->make(NexusClient::class);
        $this->assertSame('wxs_test', $mock->getLastRequest()?->getHeaderLine('X-Nexus-API-Key'));
    }

    public function testWifSwitchedOffExplicitlyIsNotOverridden(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'wif' => ['enabled' => 'false']], $this->mockHttp(0));
        $this->register($container);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('apiKey');
        $container->make(NexusClient::class);
    }

    public function testANonBooleanWifSwitchIsRejectedByName(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'wif' => ['enabled' => 'maybe']], $this->mockHttp(0));
        $this->register($container);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('nexus.wif.enabled must be a boolean');
        $container->make(NexusClient::class);
    }

    /**
     * The container's PSR-18 client is what talks to Nexus. If it were not,
     * the mock below would never be consulted and the call would attempt a
     * real connection.
     */
    public function testTheContainerBoundHttpClientIsPreferredOverDiscovery(): void
    {
        $http = $this->mockHttp();
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'], $http);
        $this->register($container);

        $this->assertSame('localhost', $container->make(NexusClient::class)->getConfig('db_host'));
    }

    public function testTheContainerLoggerIsWiredIntoTheSdk(): void
    {
        $logger = new CapturingLogger();
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'], $this->mockHttp());
        $container->instance(LoggerInterface::class, $logger);
        $this->register($container);

        $container->make(NexusClient::class);

        $this->assertNotEmpty($logger->records, 'SDK output must reach the application logger with no extra config');
        $this->assertContains('nexus: client ready', $logger->messages());
    }

    public function testTheStartupSummaryReachesTheApplicationLogWithNoSetting(): void
    {
        $logger = new CapturingLogger();
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'], $this->mockHttp());
        $container->instance(LoggerInterface::class, $logger);
        $this->register($container);

        $container->make(NexusClient::class);

        $ready = array_values(array_filter($logger->records, static fn (array $r): bool => $r['message'] === 'nexus: client ready'));
        $this->assertSame('info', $ready[0]['level'] ?? null);
        $this->assertSame(['db_host'], $ready[0]['context']['configs'] ?? null);
        $this->assertSame(['dark_mode'], $ready[0]['context']['flags'] ?? null);
    }

    public function testSyncErrorLoggingFollowsTheConfig(): void
    {
        $on = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test'], $this->mockHttp());
        $this->register($on);
        $off = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test', 'log_sync_errors' => 'false'], $this->mockHttp());
        $this->register($off);

        $config = new \ReflectionProperty(NexusClient::class, 'config');
        $read = static fn (TestApplication $app): mixed => $config->getValue($app->make(NexusClient::class));
        $this->assertTrue($this->nexusConfig($read($on))->logSyncErrors);
        $this->assertFalse($this->nexusConfig($read($off))->logSyncErrors);
    }

    public function testANonBooleanSyncErrorSwitchIsRejectedByName(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test', 'log_sync_errors' => 'maybe'], $this->mockHttp());
        $this->register($container);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('nexus.log_sync_errors must be a boolean');
        $container->make(NexusClient::class);
    }

    private function nexusConfig(mixed $value): NexusConfig
    {
        $this->assertInstanceOf(NexusConfig::class, $value);

        return $value;
    }

    public function testADedicatedLogChannelIsUsedWhenConfigured(): void
    {
        $logger = new CapturingLogger();
        $container = $this->app([
            'base_url' => 'https://test.westyx.dev',
            'api_key' => 'wxs_test',
            'log_channel' => 'nexus',
        ], $this->mockHttp());

        $manager = new class ($logger) {
            public function __construct(private readonly CapturingLogger $logger)
            {
            }

            public function channel(string $name): CapturingLogger
            {
                return $this->logger;
            }
        };
        $container->instance('log', $manager);
        $this->register($container);

        $container->make(NexusClient::class);

        $this->assertContains('nexus: client ready', $logger->messages());
    }

    public function testWifIsConfiguredWhenEnabled(): void
    {
        $exchange = json_encode(['session_token' => 'jwt-1', 'expires_in' => 3600], JSON_THROW_ON_ERROR);
        $http = new GuzzleClient(['handler' => HandlerStack::create(new MockHandler([
            new Response(200, [], $exchange),
            new Response(200, [], $this->syncBody()),
        ]))]);

        $container = $this->app([
            'base_url' => 'https://test.westyx.dev',
            'api_key' => '',
            'wif' => ['enabled' => true, 'provider' => 'azure', 'aws_region' => ''],
        ], $http);
        $this->register($container);

        $file = tempnam(sys_get_temp_dir(), 'wif-azure');
        file_put_contents((string) $file, 'azure-federated-jwt');
        putenv("AZURE_FEDERATED_TOKEN_FILE={$file}");

        try {
            $this->assertSame('localhost', $container->make(NexusClient::class)->getConfig('db_host'));
        } finally {
            @unlink((string) $file);
            putenv('AZURE_FEDERATED_TOKEN_FILE');
        }
    }

    /**
     * `php artisan vendor:publish --tag=nexus-config` has to have something to
     * copy, and it has to land at config/nexus.php.
     */
    public function testTheConfigFileIsPublishableFromTheConsole(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test']);
        $container->console = true;

        $provider = $this->register($container);
        $provider->boot();

        $paths = NexusServiceProvider::pathsToPublish(NexusServiceProvider::class, 'nexus-config');

        $this->assertCount(1, $paths);
        $this->assertSame('/app/config/nexus.php', array_values($paths)[0]);
        $this->assertFileExists((string) array_key_first($paths));
    }

    public function testNothingIsPublishedOutsideTheConsole(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test']);
        $container->console = false;

        $provider = $this->register($container);
        $provider->boot();

        $this->expectNotToPerformAssertions();
    }

    public function testTheProviderDeclaresWhatItProvides(): void
    {
        $container = $this->app(['base_url' => 'https://test.westyx.dev', 'api_key' => 'wxs_test']);
        $provider = $this->register($container);

        $this->assertSame([NexusClient::class, 'nexus'], $provider->provides());
    }

    /**
     * Auto-discovery is what makes the integration zero-configuration, and it
     * is driven entirely by this composer.json entry.
     */
    public function testAutoDiscoveryIsDeclaredInComposerJson(): void
    {
        $composer = json_decode(
            (string) file_get_contents(\dirname(__DIR__, 2) . '/composer.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );

        self::assertIsArray($composer);
        $extra = $composer['extra'] ?? null;
        self::assertIsArray($extra);
        $laravel = $extra['laravel'] ?? null;
        self::assertIsArray($laravel);
        $this->assertSame([NexusServiceProvider::class], $laravel['providers'] ?? null);
    }

    public function testThePublishedConfigFileExistsAndIsValid(): void
    {
        $path = \dirname(__DIR__, 2) . '/config/nexus.php';
        $this->assertFileExists($path);

        // The file calls Laravel's env() helper, which illuminate/support
        // declares; with no environment set it yields each key's default.
        $config = require $path;
        $this->assertIsArray($config);
        foreach (['base_url', 'api_key', 'ttl', 'log_channel', 'sse', 'wif'] as $key) {
            $this->assertArrayHasKey($key, $config);
        }
    }
}
