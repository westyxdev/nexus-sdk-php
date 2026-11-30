<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\CallableWifCredentialSource;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\WifConfig;

class ClientCloseTest extends ClientTestCase
{
    public function testCloseDeterministicallyRemovesMaterialisedFileSecretsAndBlocksPostCloseIo(): void
    {
        $syncBody = json_encode([
            'synced_at' => '2026-11-28T08:00:00Z',
            'key_type' => 'sk',
            'service_kind' => 'backend',
            'configs' => ['app.mode' => ['value' => 'live', 'source' => 'service']],
            'secrets' => [
                'TLS_CERT' => [
                    'value' => "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
                    'type' => 'file',
                    'version' => 1,
                    'source' => 'service',
                ],
            ],
            'flags' => [],
        ], JSON_THROW_ON_ERROR);

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 60),
            $this->mockHttp([$this->jsonResponse(200, $syncBody)]),
        );

        $path = $client->getSecretFilePath('TLS_CERT');
        $this->assertNotNull($path);
        $this->assertFileExists($path);
        $dir = dirname($path);
        $this->assertDirectoryExists($dir);

        // Explicit close() removes the secret file and directory immediately while object is still alive.
        $client->close();
        $this->assertFileDoesNotExist($path);
        $this->assertDirectoryDoesNotExist($dir);

        // Calling close() a second time is a safe no-op and leaves files absent.
        $client->close();
        $this->assertFileDoesNotExist($path);
        $this->assertDirectoryDoesNotExist($dir);

        // Cache reads keep serving the last snapshot without triggering a new sync.
        $this->assertSame('live', $client->getConfig('app.mode'));

        // Network/file methods fail closed after close().
        $guardedCalls = [
            'sync' => static fn () => $client->sync(),
            'getSecretFilePath' => static fn () => $client->getSecretFilePath('TLS_CERT'),
            'setSecret' => static fn () => $client->setSecret('K', 'V'),
            'deleteSecret' => static fn () => $client->deleteSecret('K'),
            'deleteSecretVersion' => static fn () => $client->deleteSecretVersion('K', 1),
            'evaluateAb' => static fn () => $client->evaluateAb(['f'], 'u1'),
            'connectStream' => static fn () => $client->connectStream(),
            'refreshSession' => static fn () => $client->refreshSession(),
        ];
        foreach ($guardedCalls as $name => $call) {
            try {
                $call();
                $this->fail("Expected {$name}() after close() to throw NexusException");
            } catch (NexusException $e) {
                $this->assertStringContainsString('closed', $e->getMessage(), $name);
            }
        }
    }

    public function testCloseClearsHeldWifSessionToken(): void
    {
        $exchangeBody = json_encode([
            'session_token' => 'wif-session-token-123',
            'expires_in' => 3600,
            'service_kind' => 'backend',
            'wif_provider' => 'custom',
        ], JSON_THROW_ON_ERROR);
        $syncBody = json_encode([
            'synced_at' => '2026-11-28T08:00:00Z',
            'key_type' => 'wif',
            'service_kind' => 'backend',
            'configs' => [],
            'secrets' => [],
            'flags' => [],
        ], JSON_THROW_ON_ERROR);

        $wif = new WifConfig(
            credentialSource: CallableWifCredentialSource::oidc(static fn () => 'oidc-jwt'),
        );

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: '', ttl: 60, wif: $wif),
            $this->mockHttp([
                $this->jsonResponse(200, $exchangeBody),
                $this->jsonResponse(200, $syncBody),
            ]),
        );

        $this->assertSame('held', $client->__debugInfo()['session']);
        $client->close();
        $this->assertSame('none', $client->__debugInfo()['session']);
    }
}
