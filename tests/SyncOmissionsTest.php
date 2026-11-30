<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\SyncError;
use WestyxNexus\Tests\Support\CapturingLogger;
use WestyxNexus\Tests\Support\ClientTestCase;

/**
 * The server leaves out a secret that has no value and a config whose secret
 * reference does not resolve, and reports both in a top-level `errors` array.
 */
class SyncOmissionsTest extends ClientTestCase
{
    public function testOmittedValuesAreDroppedAndTheErrorsArrayIsAccepted(): void
    {
        $omissions = json_encode([
            'synced_at' => '2026-10-03T08:01:00Z',
            'key_type' => 'sk',
            'service_kind' => 'backend',
            'errors' => [
                ['code' => 'config_unresolved_secret', 'resource_type' => 'config', 'key' => 'db_host', 'secret' => 'db_pass', 'detail' => 'not delivered'],
                ['code' => 'secret_not_set', 'resource_type' => 'secret', 'key' => 'db_pass', 'detail' => 'no value yet'],
            ],
        ], JSON_THROW_ON_ERROR);

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 60),
            $this->mockHttp([
                $this->jsonResponse(200, $this->syncBody(), ['ETag' => '"v1"']),
                $this->jsonResponse(200, $omissions, ['ETag' => '"v2"']),
            ]),
        );

        $this->assertSame('hunter2', $client->getSecret('db_pass'));
        $this->assertSame('localhost', $client->getConfig('db_host', 'DEFAULT'));

        $client->sync();

        $this->assertNull($client->getSecret('db_pass'));
        $this->assertSame('DEFAULT', $client->getConfig('db_host', 'DEFAULT'));
    }

    private const UNRESOLVED = ['code' => 'config_unresolved_secret', 'resource_type' => 'config', 'key' => 'db_url', 'secret' => 'db_pass', 'detail' => 'the secret has no value'];
    private const NOT_SET = ['code' => 'secret_not_set', 'resource_type' => 'secret', 'key' => 'api_token', 'detail' => 'no value yet'];

    /** @param list<mixed> $errors */
    private function bodyWith(array $errors): string
    {
        return $this->syncBody(['errors' => $errors]);
    }

    /** @return list<array<mixed>> */
    private static function omissionWarnings(CapturingLogger $logger): array
    {
        return array_values(array_column(array_filter(
            $logger->records,
            static fn (array $r): bool => $r['message'] === 'nexus: the server did not deliver a resource',
        ), 'context'));
    }

    public function testEachNewOmissionIsLoggedOnceAndKeptForTheAccessor(): void
    {
        $logger = new CapturingLogger();
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 60, logger: $logger),
            $this->mockHttp([
                $this->jsonResponse(200, $this->bodyWith([self::UNRESOLVED])),
                $this->jsonResponse(200, $this->bodyWith([self::UNRESOLVED, self::NOT_SET])),
                $this->jsonResponse(304),
                $this->jsonResponse(200, $this->syncBody()),
            ]),
        );

        $this->assertEquals([new SyncError('config_unresolved_secret', 'config', 'db_url', 'db_pass', 'the secret has no value')], $client->syncErrors());
        $this->assertCount(1, self::omissionWarnings($logger));

        $client->sync();
        $warnings = self::omissionWarnings($logger);
        $this->assertCount(2, $warnings, 'an omission already reported is not repeated');
        $this->assertSame(['code' => 'secret_not_set', 'resource_type' => 'secret', 'key' => 'api_token', 'secret' => null, 'detail' => 'no value yet'], $warnings[1]);

        $client->sync();
        $this->assertCount(2, $client->syncErrors(), 'a 304 keeps what the last snapshot reported');

        $client->sync();
        $this->assertSame([], $client->syncErrors());
    }

    public function testTheWarningsCanBeSwitchedOff(): void
    {
        $logger = new CapturingLogger();
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', logger: $logger, logSyncErrors: false),
            $this->mockHttp([$this->jsonResponse(200, $this->bodyWith([self::NOT_SET]))]),
        );

        $this->assertCount(1, $client->syncErrors());
        $this->assertSame([], self::omissionWarnings($logger));
    }

    public function testMalformedEntriesNeverFailASync(): void
    {
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'),
            $this->mockHttp([$this->jsonResponse(200, $this->bodyWith([
                'not an object',
                ['code' => 'secret_not_set', 'resource_type' => 'secret'],
                ['code' => 7, 'resource_type' => 'secret', 'key' => 'k'],
                self::NOT_SET,
            ]))]),
        );

        $this->assertCount(1, $client->syncErrors());
        $this->assertSame('', SyncError::parseAll(['errors' => [['code' => 'c', 'resource_type' => 't', 'key' => 'k']]])[0]->detail);
        $this->assertSame([], SyncError::parseAll(['errors' => 'nope']));
    }

    public function testAtMostTwoHundredEntriesAreKept(): void
    {
        $many = array_map(static fn (int $i): array => ['key' => "k{$i}"] + self::NOT_SET, range(1, 250));

        $this->assertCount(200, SyncError::parseAll(['errors' => $many]));
    }
}
