<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;

/**
 * Config values arrive in /v1/sync as native JSON values (json.RawMessage on
 * the backend) and must preserve their exact JSON type without double-decoding.
 */
class ConfigDecodingTest extends ClientTestCase
{
    /**
     * @param array<string, mixed> $configs key => native JSON value
     */
    private function clientWithConfigs(array $configs): NexusClient
    {
        $entries = [];
        foreach ($configs as $key => $value) {
            $entries[$key] = ['value' => $value, 'source' => 'service'];
        }

        return NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 300),
            $this->mockHttp([$this->jsonResponse(200, $this->syncBody(['configs' => $entries]))]),
        );
    }

    #[DataProvider('values')]
    public function testAValueRoundTripsToItsJsonType(mixed $value, mixed $expected): void
    {
        $this->assertSame($expected, $this->clientWithConfigs(['k' => $value])->getConfig('k', 'UNSET'));
    }

    /** @return iterable<string, array{mixed, mixed}> */
    public static function values(): iterable
    {
        yield 'string' => ['localhost', 'localhost'];
        yield 'empty string' => ['', ''];
        yield 'numeric string stays string' => ['8080', '8080'];
        yield 'boolean string stays string' => ['true', 'true'];
        yield 'null string stays string' => ['null', 'null'];
        yield 'json object string stays string' => ['{"a":1}', '{"a":1}'];
        yield 'quoted string stays string' => ['"quoted"', '"quoted"'];
        yield 'int' => [42, 42];
        yield 'zero' => [0, 0];
        yield 'negative int' => [-7, -7];
        yield 'float' => [1.5, 1.5];
        yield 'true' => [true, true];
        yield 'false' => [false, false];
        yield 'null' => [null, null];
        yield 'object' => [['a' => 1], ['a' => 1]];
        yield 'array' => [[1, 2, 3], [1, 2, 3]];
    }

    public function testAnIntegerAbove2To53SurvivesExactly(): void
    {
        $client = $this->clientWithConfigs(['max_id' => 9007199254740993]);

        $this->assertSame(9007199254740993, $client->getConfig('max_id'));
        $this->assertSame('9007199254740993', (string) $client->getConfig('max_id'));
    }

    /** Integers above PHP_INT_MAX survive losslessly as strings (JSON_BIGINT_AS_STRING), scalar and nested. */
    public function testUnsigned64BitIntegersSurviveLosslessly(): void
    {
        $raw = '{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend","configs":{'
            . '"big":{"value":18446744073709551615,"source":"service"},'
            . '"nested":{"value":{"id":18446744073709551615,"list":[9223372036854775808]},"source":"service"}'
            . '},"secrets":{},"flags":{}}';

        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 300),
            $this->mockHttp([$this->jsonResponse(200, $raw)]),
        );

        $this->assertSame('18446744073709551615', $client->getConfig('big'));
        $this->assertSame(
            ['id' => '18446744073709551615', 'list' => ['9223372036854775808']],
            $client->getConfig('nested'),
        );
    }

    public function testAMissingKeyReturnsTheDefault(): void
    {
        $this->assertSame('fallback', $this->clientWithConfigs([])->getConfig('nope', 'fallback'));
    }

    public function testAnEntryWithNoValueReturnsTheDefaultWithoutRaising(): void
    {
        $body = $this->syncBody(['configs' => ['broken' => ['source' => 'service']]]);
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 300),
            $this->mockHttp([$this->jsonResponse(200, $body)]),
        );

        $this->assertSame('DEFAULT', $client->getConfig('broken', 'DEFAULT'));
    }

    public function testGetAllConfigsReturnsEveryEntryWithItsNativeType(): void
    {
        $client = $this->clientWithConfigs([
            'host' => 'localhost',
            'port' => 5432,
            'port_str' => '5432',
            'enabled' => true,
            'extra' => null,
        ]);

        $this->assertSame(
            ['host' => 'localhost', 'port' => 5432, 'port_str' => '5432', 'enabled' => true, 'extra' => null],
            $client->getAllConfigs(),
        );
    }

    public function testGetAllConfigsSkipsMalformedEntries(): void
    {
        $body = $this->syncBody(['configs' => [
            'good' => ['value' => 'yes'],
            'broken' => ['source' => 'service'],
        ]]);
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 300),
            $this->mockHttp([$this->jsonResponse(200, $body)]),
        );

        $this->assertSame(['good' => 'yes'], $client->getAllConfigs());
    }

    public function testFlagsFallBackToTheDefaultWhenTheEntryIsMalformed(): void
    {
        $body = $this->syncBody(['flags' => [
            'broken' => ['source' => 'service'],
            'string_false' => ['is_active' => 'false'],
        ]]);
        $client = NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 300),
            $this->mockHttp([$this->jsonResponse(200, $body)]),
        );

        $this->assertTrue($client->getFlag('broken', true));
        $this->assertFalse($client->getFlag('broken', false));
        $this->assertNull($client->findFlag('string_false'));
        $this->assertSame([], $client->getAllFlags());
    }
}
