<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\CapturingLogger;
use WestyxNexus\Tests\Support\ClientTestCase;

/**
 * The startup record: the names the first sync delivered, never a value.
 */
class StartupSummaryTest extends ClientTestCase
{
    /** @var list<string> */
    private array $lines = [];

    protected function setUp(): void
    {
        $this->lines = [];
        $lines = &$this->lines;
        (new \ReflectionProperty(NexusClient::class, 'startupSink'))
            ->setValue(null, static function (string $line) use (&$lines): void {
                $lines[] = $line;
            });
    }

    protected function tearDown(): void
    {
        (new \ReflectionProperty(NexusClient::class, 'startupSink'))->setValue(null, null);
        putenv(NexusClient::LOG_STARTUP_ENV);
    }

    private function body(): string
    {
        return $this->syncBody([
            'configs' => ['z_last' => ['value' => '"1"'], 'a_first' => ['value' => '"2"']],
            'secrets' => ['DB_PASSWORD' => ['value' => 'hunter2', 'type' => 'text']],
            'flags' => ['dark_mode' => ['is_active' => true]],
        ]);
    }

    private function create(?CapturingLogger $logger = null, ?string $body = null): NexusClient
    {
        return NexusClient::create(
            new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', logger: $logger),
            $this->mockHttp([$this->jsonResponse(200, $body ?? $this->body())]),
        );
    }

    public function testTheLoggerReceivesTheNamesSorted(): void
    {
        $logger = new CapturingLogger();
        $this->create($logger);

        $ready = array_values(array_filter($logger->records, static fn (array $r): bool => $r['message'] === 'nexus: client ready'));
        $this->assertCount(1, $ready);
        $this->assertSame('info', $ready[0]['level']);
        $this->assertSame(['a_first', 'z_last'], $ready[0]['context']['configs']);
        $this->assertSame(['DB_PASSWORD'], $ready[0]['context']['secrets']);
        $this->assertSame(['dark_mode'], $ready[0]['context']['flags']);
        $this->assertStringNotContainsString('hunter2', $logger->flattened());
    }

    public function testALongListIsCappedWithACount(): void
    {
        $configs = [];
        foreach (range(1, 60) as $i) {
            $configs[sprintf('c%02d', $i)] = ['value' => '"v"'];
        }
        $logger = new CapturingLogger();
        $this->create($logger, $this->syncBody(['configs' => $configs]));

        $ready = array_values(array_filter($logger->records, static fn (array $r): bool => $r['message'] === 'nexus: client ready'));
        $listed = $ready[0]['context']['configs'];
        $this->assertIsArray($listed);
        $this->assertCount(51, $listed);
        $this->assertSame('c50', $listed[49]);
        $this->assertSame('+10 more', $listed[50]);
    }

    public function testWithoutALoggerTheVariableWritesOneLine(): void
    {
        putenv(NexusClient::LOG_STARTUP_ENV . '=1');
        $this->create();

        $this->assertSame(
            ['westyx-nexus: client loaded configs=[a_first, z_last] secrets=[DB_PASSWORD] flags=[dark_mode]'],
            $this->lines,
        );
    }

    public function testWithoutTheVariableABareClientStaysSilent(): void
    {
        $this->create();

        $this->assertSame([], $this->lines);
    }

    public function testWithALoggerTheVariableAddsNothing(): void
    {
        putenv(NexusClient::LOG_STARTUP_ENV . '=1');
        $this->create(new CapturingLogger());

        $this->assertSame([], $this->lines);
    }

    public function testALineBreakInANameCannotSplitTheLine(): void
    {
        putenv(NexusClient::LOG_STARTUP_ENV . '=1');
        $this->create(null, $this->syncBody(['configs' => ["evil\ninjected" => ['value' => '"v"']], 'secrets' => [], 'flags' => []]));

        $this->assertSame(['westyx-nexus: client loaded configs=[evil injected] secrets=[] flags=[]'], $this->lines);
    }

    /** The real sink, in a CLI process of its own: the line reaches stderr, not stdout. */
    public function testTheCliSinkIsStderr(): void
    {
        $autoload = var_export(dirname(__DIR__) . '/vendor/autoload.php', true);
        $body = var_export($this->body(), true);
        $code = <<<PHP
            require {$autoload};
            \$http = new GuzzleHttp\\Client(['handler' => GuzzleHttp\\HandlerStack::create(new GuzzleHttp\\Handler\\MockHandler([
                new GuzzleHttp\\Psr7\\Response(200, [], {$body}),
            ]))]);
            WestyxNexus\\NexusClient::create(new WestyxNexus\\NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test'), \$http);
            PHP;

        $process = proc_open(
            [PHP_BINARY, '-r', $code],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            [NexusClient::LOG_STARTUP_ENV => '1', 'PATH' => (string) getenv('PATH')],
        );
        $this->assertIsResource($process);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        $this->assertSame(0, proc_close($process), (string) $stderr);

        $this->assertSame('', $stdout);
        $this->assertSame("westyx-nexus: client loaded configs=[a_first, z_last] secrets=[DB_PASSWORD] flags=[dark_mode]\n", $stderr);
    }
}
