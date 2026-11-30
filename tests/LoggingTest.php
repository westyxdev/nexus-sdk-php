<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Psr7\Request;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\CapturingLogger;
use WestyxNexus\Tests\Support\ClientTestCase;

/**
 * What the SDK reports through the PSR-3 logger, and - more importantly - what
 * it must never report.
 */
class LoggingTest extends ClientTestCase
{
    private const TEXT_SECRET_KEY = 'DATABASE_PASSWORD';
    private const TEXT_SECRET_VALUE = 'sup3r-s3cret-value';
    private const FILE_SECRET_KEY = 'TLS_CLIENT_KEY';
    private const FILE_SECRET_VALUE = '-----BEGIN ' . "PRIVATE KEY-----\nMIIEvQIBADAN\n-----END " . "PRIVATE KEY-----\n";
    private const API_KEY = 'wxs_live_do_not_log_me';

    /**
     * @param array<int, mixed> $extraResponses
     */
    private function loggedClient(CapturingLogger $logger, array $extraResponses = []): NexusClient
    {
        $body = $this->syncBody([
            'secrets' => [
                self::TEXT_SECRET_KEY => ['value' => self::TEXT_SECRET_VALUE, 'type' => 'text'],
                self::FILE_SECRET_KEY => ['value' => self::FILE_SECRET_VALUE, 'type' => 'file'],
            ],
        ]);

        return NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                apiKey: self::API_KEY,
                ttl: 0,
                logger: $logger,
            ),
            $this->mockHttp(array_merge([$this->jsonResponse(200, $body)], $extraResponses)),
        );
    }

    /**
     * The guard the whole logging surface stands on. A secret store that prints
     * its own contents into the application log has moved the secret from a
     * place with access control to a place without one. Key names may appear,
     * so an operator can tell which secret a line is about.
     */
    public function testNoSecretValueEverReachesTheLogger(): void
    {
        $logger = new CapturingLogger();
        $client = $this->loggedClient($logger, [
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(200, $this->syncBody()),
            $this->jsonResponse(201),
        ]);

        // Drive the paths that see secret material.
        $client->getSecret(self::TEXT_SECRET_KEY);
        $client->getSecretFilePath(self::FILE_SECRET_KEY);
        $client->setSecret('ANOTHER_SECRET', 'another-secret-value');

        $output = $logger->flattened();
        $this->assertNotSame('', $output, 'the logger must actually be used, or this test proves nothing');

        foreach ([
            self::TEXT_SECRET_VALUE,
            self::FILE_SECRET_VALUE,
            'another-secret-value',
            self::API_KEY,
        ] as $forbidden) {
            $this->assertStringNotContainsString(
                $forbidden,
                $output,
                "\"{$forbidden}\" must never appear in SDK log output",
            );
        }
    }

    public function testTheLoggerIsActuallyWiredUp(): void
    {
        $logger = new CapturingLogger();
        $this->loggedClient($logger);

        $this->assertNotEmpty($logger->records, 'NexusConfig::$logger must receive SDK output');
        $this->assertContains('nexus: client ready', $logger->messagesAt('info'));
        $this->assertContains('nexus: sync completed', $logger->messagesAt('debug'));
    }

    /**
     * Values belong in the PSR-3 context array. A message that interpolates
     * them is a unique string per occurrence, which no log aggregator can group
     * or query.
     */
    public function testValuesTravelAsStructuredContextNotInterpolatedText(): void
    {
        $logger = new CapturingLogger();
        $this->loggedClient($logger);

        $sync = null;
        foreach ($logger->records as $record) {
            if ($record['message'] === 'nexus: sync completed') {
                $sync = $record;
            }
        }

        $this->assertNotNull($sync);
        $this->assertSame('nexus: sync completed', $sync['message'], 'the message must carry no values');
        $this->assertSame(1, $sync['context']['configs']);
        $this->assertSame(2, $sync['context']['secrets']);
        $this->assertSame(1, $sync['context']['flags']);
        $this->assertSame('sk', $sync['context']['key_type']);
    }

    public function testANotModifiedSyncIsReportedAtDebug(): void
    {
        $logger = new CapturingLogger();
        $client = $this->loggedClient($logger, [$this->jsonResponse(304)]);
        $client->getConfig('db_host');

        $this->assertContains('nexus: sync not modified', $logger->messagesAt('debug'));
    }

    public function testAFailedRefreshIsReportedAtError(): void
    {
        $logger = new CapturingLogger();
        $client = $this->loggedClient($logger, [
            new ConnectException('connection refused', new Request('GET', '/v1/sync')),
        ]);
        $client->getConfig('db_host');

        $this->assertContains('nexus: refresh failed, serving the cached snapshot', $logger->messagesAt('error'));
    }

    public function testNothingIsLoggedWhenNoLoggerIsConfigured(): void
    {
        // The default is silence; this simply must not raise.
        $client = $this->skClient();
        $this->assertSame('localhost', $client->getConfig('db_host'));
    }
}
