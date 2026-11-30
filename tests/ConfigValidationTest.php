<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use WestyxNexus\NexusConfig;

/**
 * Configuration is resolved and validated once, at construction, and a bad
 * value is rejected naming the option, the value, and the array index.
 *
 * Coercion is the failure mode being avoided here. A cooldown quietly clamped
 * to zero is a reconnect storm and a cooldown array quietly accepted as empty
 * is a type error thrown from inside the streaming loop, where nothing can
 * catch it - in both cases days after the mistake was made, with nothing
 * pointing back at the option that caused it.
 */
class ConfigValidationTest extends TestCase
{
    private const URL = 'https://test.westyx.dev';

    public function testAValidConfigIsAccepted(): void
    {
        $config = new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', ttl: 30);
        $this->assertSame(30, $config->ttl);
    }

    public function testZeroTtlIsAllowed(): void
    {
        $this->assertSame(0, (new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', ttl: 0))->ttl);
    }

    public function testNegativeTtlIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('nexus: ttl must be zero or greater (got -1)');
        new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', ttl: -1);
    }

    public function testAnEmptyReconnectScheduleIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('sseReconnectCooldown must not be an empty array');
        new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', sseReconnectCooldown: []);
    }

    public function testAZeroReconnectCooldownIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('sseReconnectCooldown must be at least 1 minute (got 0)');
        new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', sseReconnectCooldown: 0);
    }

    public function testAnOutOfRangeScheduleEntryIsRejectedNamingItsIndex(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('sseReconnectCooldown[2] must be at least 1 minute (got -5)');
        new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', sseReconnectCooldown: [5, 10, -5]);
    }

    public function testAWronglyTypedScheduleEntryIsRejectedNamingItsIndex(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('sseReconnectCooldown[1] must be an int (got string)');
        new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', sseReconnectCooldown: [5, 'ten']);
    }

    public function testAValidScheduleIsAccepted(): void
    {
        $config = new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', sseReconnectCooldown: [2, 5, 10]);
        $this->assertSame([2, 5, 10], $config->sseReconnectCooldown);
    }

    public function testNonPositiveStreamTimeoutsAreRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('sseConnectTimeout must be at least 1 second (got 0)');
        new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', sseConnectTimeout: 0);
    }

    public function testNonPositiveIdleTimeoutIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('sseIdleTimeout must be at least 1 second (got -3)');
        new NexusConfig(baseUrl: self::URL, apiKey: 'wxs_test', sseIdleTimeout: -3);
    }

    public function testPlainHttpIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/must use https/');
        new NexusConfig(baseUrl: 'http://test.westyx.dev', apiKey: 'wxs_test');
    }

    #[DataProvider('loopbackUrls')]
    public function testPlainHttpIsAllowedOnLoopback(string $url): void
    {
        $this->assertSame($url, (new NexusConfig(baseUrl: $url, apiKey: 'wxs_test'))->baseUrl);
    }

    /** @return iterable<string, array{string}> */
    public static function loopbackUrls(): iterable
    {
        yield 'localhost' => ['http://localhost:8080'];
        yield 'ipv4 loopback' => ['http://127.0.0.1:8080'];
        yield 'ipv4 loopback range' => ['http://127.13.9.2:8080'];
        yield 'ipv6 loopback' => ['http://[::1]:8080'];
    }

    public function testANonLoopbackIpOverPlainHttpIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new NexusConfig(baseUrl: 'http://10.0.0.5:8080', apiKey: 'wxs_test');
    }
}
