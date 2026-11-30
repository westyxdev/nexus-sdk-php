<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use Psr\Log\LogLevel;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Support\SafeLog;
use WestyxNexus\Tests\Support\CapturingLogger;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\ThrowingLogger;

/**
 * A failing diagnostic sink must not become a failure of the operation it was
 * reporting on. The SDK logs from inside the config, secret and WIF paths, and
 * a PSR-3 logger may throw (a Monolog handler on a full disk is the common
 * case), so every internal log call is routed through SafeLog.
 */
final class LoggerResilienceTest extends ClientTestCase
{
    public function testClientCreationSurvivesAThrowingLogger(): void
    {
        // create() logs "client ready" on the way out; before the guard, a
        // throwing logger turned that into a failed construction.
        $client = NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                apiKey: 'wxs_test',
                ttl: 60,
                logger: new ThrowingLogger(),
            ),
            $this->mockHttp([$this->jsonResponse(200, $this->syncBody())]),
        );

        self::assertInstanceOf(NexusClient::class, $client);
    }

    public function testAConfigReadSurvivesAThrowingLogger(): void
    {
        // ttl:0 forces every read to re-sync, so the read path's own logging
        // (sync's debug lines) is exercised too, not just construction.
        $client = NexusClient::create(
            new NexusConfig(
                baseUrl: 'https://test.westyx.dev',
                apiKey: 'wxs_test',
                ttl: 0,
                logger: new ThrowingLogger(),
            ),
            $this->mockHttp([
                $this->jsonResponse(200, $this->syncBody()),
                $this->jsonResponse(200, $this->syncBody()),
            ]),
        );

        self::assertSame('localhost', $client->getConfig('db_host'));
    }

    public function testSafeLogSwallowsAThrowingLoggerAtEveryLevel(): void
    {
        $logger = new ThrowingLogger();

        SafeLog::debug($logger, 'd', ['k' => 'v']);
        SafeLog::info($logger, 'i', ['k' => 'v']);
        SafeLog::warning($logger, 'w', ['k' => 'v']);
        SafeLog::error($logger, 'e', ['k' => 'v']);

        // Reaching here means every throw was contained.
        $this->addToAssertionCount(1);
    }

    public function testSafeLogForwardsToAWorkingLogger(): void
    {
        // Non-vacuous: SafeLog must actually log through a healthy logger, at the
        // level it was called with, rather than swallowing everything.
        $logger = new CapturingLogger();

        SafeLog::debug($logger, 'd', ['k' => 'v']);
        SafeLog::info($logger, 'i');
        SafeLog::warning($logger, 'w');
        SafeLog::error($logger, 'e');

        self::assertSame(['d'], $logger->messagesAt(LogLevel::DEBUG));
        self::assertSame(['i'], $logger->messagesAt(LogLevel::INFO));
        self::assertSame(['w'], $logger->messagesAt(LogLevel::WARNING));
        self::assertSame(['e'], $logger->messagesAt(LogLevel::ERROR));
        self::assertSame(['k' => 'v'], $logger->records[0]['context']);
    }

    public function testSafeLogIsANoOpForANullLogger(): void
    {
        SafeLog::error(null, 'no logger', []);

        $this->addToAssertionCount(1);
    }
}
