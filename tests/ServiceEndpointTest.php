<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\RequestRecorder;

/** The endpoint from WESTYX_SERVICE_ENDPOINT when the baseUrl argument is empty. */
final class ServiceEndpointTest extends ClientTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        putenv(NexusConfig::SERVICE_ENDPOINT_ENV);
    }

    protected function tearDown(): void
    {
        putenv(NexusConfig::SERVICE_ENDPOINT_ENV);
        parent::tearDown();
    }

    public function testTheVariableSuppliesTheEndpointTrimmed(): void
    {
        $this->setVariable('  https://env.westyx.dev/  ');
        $config = new NexusConfig(apiKey: 'wxs_test');

        self::assertSame('https://env.westyx.dev/', $config->baseUrl);

        $history = new RequestRecorder();
        NexusClient::create($config, $this->mockHttpWithHistory([$this->jsonResponse(200, $this->syncBody())], $history));
        self::assertSame('https://env.westyx.dev/v1/sync', (string) $this->requestAt($history, 0)->getUri());
    }

    public function testABlankArgumentCountsAsEmpty(): void
    {
        $this->setVariable('https://env.westyx.dev');

        self::assertSame('https://env.westyx.dev', (new NexusConfig('   ', 'wxs_test'))->baseUrl);
    }

    public function testTheArgumentWins(): void
    {
        $this->setVariable('https://env.westyx.dev');

        self::assertSame('https://field.westyx.dev', (new NexusConfig('https://field.westyx.dev', 'wxs_test'))->baseUrl);
    }

    public function testHttpOnLoopbackFromTheVariableIsAccepted(): void
    {
        $this->setVariable('http://localhost:8080');

        self::assertSame('http://localhost:8080', (new NexusConfig(apiKey: 'wxs_test'))->baseUrl);
    }

    /**
     * @return iterable<string, array{?string, string, string}>
     */
    public static function rejected(): iterable
    {
        yield 'neither' => [null, '', 'baseUrl is required - pass it to NexusConfig or set WESTYX_SERVICE_ENDPOINT'];
        yield 'blank variable is unset' => ['   ', '', 'baseUrl is required'];
        yield 'variable without a scheme' => ['svc.westyx.dev', '', 'WESTYX_SERVICE_ENDPOINT must use https (got "svc.westyx.dev")'];
        yield 'plain http variable' => ['http://svc.westyx.dev', '', 'WESTYX_SERVICE_ENDPOINT must use https'];
        yield 'variable without a host' => ['https:svc.westyx.dev', '', 'WESTYX_SERVICE_ENDPOINT has no host'];
        yield 'plain http argument' => ['https://env.westyx.dev', 'http://svc.westyx.dev', 'baseUrl must use https'];
        yield 'argument without a host' => [null, 'https:svc.westyx.dev', 'baseUrl has no host'];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejected')]
    public function testErrorsNameTheirSource(?string $variable, string $argument, string $message): void
    {
        if ($variable !== null) {
            $this->setVariable($variable);
        }

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);
        new NexusConfig($argument, 'wxs_test');
    }

    private function setVariable(string $value): void
    {
        putenv(NexusConfig::SERVICE_ENDPOINT_ENV . '=' . $value);
    }
}
