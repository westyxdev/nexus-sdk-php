<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;

/**
 * A client must not print its credentials.
 *
 * Two PHP facts drive the shape of this, both measured on php:8.3-cli rather
 * than assumed. `var_dump` and `print_r` ignore property visibility, so
 * `private` protects nothing from them - but both honour `__debugInfo()` on 8.3,
 * `print_r` included. And `zend.exception_ignore_args` is `0` when no php.ini is
 * present, which is the state of the official image and of most containers, so
 * an exception trace carries string arguments in full to anything that walks it.
 *
 * `var_export` has no override hook, so `NexusConfig` keeps the key out of its
 * property table entirely (a static `WeakMap` keyed by instance) rather than
 * relying on a hook that does not exist for this channel.
 */
final class RedactionTest extends ClientTestCase
{
    private const API_KEY = 'wxs_regression_api_key_value';

    private const SECRET_VALUE = 'regression-secret-plaintext-value';

    private function syncBodyWithSecret(): string
    {
        return json_encode([
            'key_type' => 'sk',
            'service_kind' => 'backend',
            'configs' => ['db_host' => ['value' => 'localhost']],
            'flags' => [],
            'secrets' => ['API_TOKEN' => ['type' => 'text', 'value' => self::SECRET_VALUE]],
        ], JSON_THROW_ON_ERROR);
    }

    private function client(): NexusClient
    {
        return NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: self::API_KEY),
            $this->mockHttp([$this->jsonResponse(200, $this->syncBodyWithSecret())]),
        );
    }

    /**
     * @return array<string, array{0: string, 1: callable(NexusClient): string}>
     */
    public static function channels(): array
    {
        return [
            'var_dump' => ['var_dump', static function (NexusClient $client): string {
                ob_start();
                var_dump($client);

                return (string) ob_get_clean();
            }],
            'print_r' => ['print_r', static fn (NexusClient $client): string => print_r($client, true)],
            'json_encode' => ['json_encode', static fn (NexusClient $client): string => (string) json_encode($client)],
            'serialize' => ['serialize', static fn (NexusClient $client): string => serialize($client)],
            'var_export' => ['var_export', static fn (NexusClient $client): string => var_export($client, true)],
        ];
    }

    /**
     * @param callable(NexusClient): string $render
     */
    #[DataProvider('channels')]
    public function testTheChannelCarriesNeitherTheKeyNorASecret(string $name, callable $render): void
    {
        $client = $this->client();
        // Prove the secret really is cached, so "absent from the output" means
        // redacted rather than never loaded.
        self::assertSame(self::SECRET_VALUE, $client->getSecret('API_TOKEN'));

        $rendered = $render($client);

        self::assertNotSame('', $rendered, "{$name} rendered nothing, which would pass vacuously");
        self::assertStringNotContainsString(self::API_KEY, $rendered, "{$name} leaks the API key");
        self::assertStringNotContainsString(self::SECRET_VALUE, $rendered, "{$name} leaks a secret value");
    }

    public function testTheRedactedRenderingIsStillUseful(): void
    {
        // A "fix" that returns a constant would pass the absence checks above.
        $rendered = print_r($this->client(), true);

        self::assertStringContainsString('test.westyx.dev', $rendered);
        self::assertStringContainsString('sk', $rendered);
    }

    public function testTheRenderingCarriesNoKeyPrefixOrLength(): void
    {
        // A redaction that reveals a shape is still a disclosure. The length is
        // checked as the length-preserving mask a shape leak would emit, not as
        // a bare number - the dump carries an unrelated Unix-time expiresAt.
        $rendered = print_r($this->client(), true);

        self::assertStringNotContainsString('wxs_', $rendered);
        self::assertStringNotContainsString(str_repeat('*', strlen(self::API_KEY)), $rendered);
    }

    public function testTheConfigDoesNotCarryTheKeyThroughItsOwnChannels(): void
    {
        $config = new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: self::API_KEY);

        self::assertStringNotContainsString(self::API_KEY, print_r($config, true));
        self::assertStringNotContainsString(self::API_KEY, (string) json_encode($config));
        self::assertStringNotContainsString(self::API_KEY, serialize($config));
        self::assertStringNotContainsString(self::API_KEY, var_export($config, true));
        // The value is still reachable where it is needed.
        self::assertSame(self::API_KEY, $config->apiKey());
    }

    /** A WIF session token is a bearer credential, so no channel renders it either. */
    public function testNoChannelCarriesTheWifSessionToken(): void
    {
        $client = NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                wif: new \WestyxNexus\WifConfig(
                    credentialSource: \WestyxNexus\CallableWifCredentialSource::oidc(static fn (): string => 'oidc'),
                ),
            ),
            $this->mockHttp([
                $this->jsonResponse(200, (string) json_encode(['session_token' => 'regression-session-jwt', 'expires_in' => 3600])),
                $this->jsonResponse(200, $this->syncBodyWithSecret()),
            ]),
        );

        foreach (self::channels() as [$name, $render]) {
            self::assertStringNotContainsString('regression-session-jwt', $render($client), "{$name} rendered the session token");
        }
    }

    /**
     * The cache holds every synced secret in plaintext for `getSecret()` to
     * return; the same var_export exposure applied here, at a larger scale
     * than the single API key.
     */
    public function testTheCacheDoesNotCarryASecretThroughVarExport(): void
    {
        $snapshot = ['secrets' => ['API_TOKEN' => ['type' => 'text', 'value' => self::SECRET_VALUE]]];
        $cache = new \WestyxNexus\Cache(60);
        $cache->set($snapshot);

        self::assertStringNotContainsString(self::SECRET_VALUE, var_export($cache, true));
        // The value is still reachable where it is needed.
        self::assertSame($snapshot, $cache->data());
    }

    /**
     * With `zend.exception_ignore_args=0` a trace carries string arguments in
     * full. `#[\SensitiveParameter]` replaces the value with a
     * `SensitiveParameterValue` object under either setting.
     */
    public function testASecretValueNeverReachesAnExceptionTrace(): void
    {
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: self::API_KEY),
            $this->mockHttp([
                $this->jsonResponse(200, $this->syncBodyWithSecret()),
                $this->jsonResponse(500, '{}'),
            ]),
        );

        try {
            $client->setSecret('K', self::SECRET_VALUE);
            self::fail('expected the write to fail');
        } catch (\Throwable $e) {
            $fromArgs = '';
            foreach ($e->getTrace() as $frame) {
                foreach ($frame['args'] ?? [] as $arg) {
                    if (is_string($arg)) {
                        $fromArgs .= $arg . '|';
                    }
                }
            }

            self::assertStringNotContainsString(self::SECRET_VALUE, $fromArgs);
            self::assertStringNotContainsString(self::SECRET_VALUE, $e->getTraceAsString());
            self::assertStringNotContainsString(self::API_KEY, $e->getTraceAsString());
        }
    }
}
