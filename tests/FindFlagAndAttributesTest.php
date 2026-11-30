<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use WestyxNexus\Exceptions\NexusAbAddonNotAvailableException;
use WestyxNexus\NexusClient;
use WestyxNexus\NexusConfig;
use WestyxNexus\Tests\Support\ClientTestCase;
use WestyxNexus\Tests\Support\RequestRecorder;

/**
 * findFlag(), and the attribute contract of evaluateAb().
 *
 * getFlag() collapses "the flag does not exist" and "it exists and is off" into
 * one boolean. An OpenFeature provider has to tell them apart - it must answer
 * FLAG_NOT_FOUND rather than resolve the caller's default and report success - so
 * the client exposes findFlag(), and getFlag() is expressed in terms of it.
 */
class FindFlagAndAttributesTest extends ClientTestCase
{
    private function config(): NexusConfig
    {
        return new NexusConfig(baseUrl: 'https://test.westyx.dev', apiKey: 'wxs_test', ttl: 60);
    }

    /**
     * @param array<int, mixed> $extraResponses
     */
    private function clientWith(string $syncBody, array $extraResponses = []): NexusClient
    {
        return NexusClient::create(
            $this->config(),
            $this->mockHttp(array_merge([$this->jsonResponse(200, $syncBody)], $extraResponses)),
        );
    }

    /**
     * @param array<int, mixed> $extraResponses
     */
    private function recordingClient(RequestRecorder $history, array $extraResponses = []): NexusClient
    {
        return NexusClient::create(
            $this->config(),
            $this->mockHttpWithHistory(
                array_merge([$this->jsonResponse(200, $this->syncBody())], $extraResponses),
                $history,
            ),
        );
    }

    private function flagsBody(): string
    {
        return $this->syncBody(['flags' => [
            'on' => ['is_active' => true],
            'off' => ['is_active' => false],
        ]]);
    }

    // ── findFlag ──────────────────────────────────────────────────────────────

    public function testFindFlagDistinguishesAbsentFromOff(): void
    {
        $client = $this->clientWith($this->flagsBody());

        $this->assertTrue($client->findFlag('on'));
        $this->assertFalse($client->findFlag('off'));
        $this->assertNull($client->findFlag('absent'));

        // getFlag cannot express the difference, which is why findFlag exists:
        // both of these are false.
        $this->assertFalse($client->getFlag('off'));
        $this->assertFalse($client->getFlag('absent'));
    }

    public function testGetFlagStillHonoursItsDefault(): void
    {
        $client = $this->clientWith($this->flagsBody());

        // A present flag wins over the default; an absent one does not.
        $this->assertFalse($client->getFlag('off', true));
        $this->assertTrue($client->getFlag('absent', true));
    }

    public function testFindFlagIgnoresAMalformedEntry(): void
    {
        $client = $this->clientWith($this->syncBody([
            'flags' => ['broken' => ['no_is_active_here' => true]],
        ]));

        $this->assertNull($client->findFlag('broken'));
    }

    // ── evaluateAb attribute values ───────────────────────────────────────────

    /**
     * @return iterable<string, array{mixed, string}>
     */
    public static function nonStringAttributes(): iterable
    {
        yield 'int' => [30, 'int'];
        yield 'bool' => [true, 'bool'];
        yield 'float' => [1.5, 'float'];
        yield 'array' => [['a'], 'array'];
        yield 'object' => [new \stdClass(), 'stdClass'];
    }

    #[DataProvider('nonStringAttributes')]
    public function testEvaluateAbRefusesANonStringAttribute(mixed $value, string $typeName): void
    {
        $history = new RequestRecorder();
        $client = $this->recordingClient($history);

        try {
            $client->evaluateAb(['x'], 'u', ['age' => $value]);
            $this->fail('a non-string attribute must be refused');
        } catch (\InvalidArgumentException $e) {
            // The attribute and the type it received are the whole point.
            $this->assertStringContainsString("'age'", $e->getMessage());
            $this->assertStringContainsString($typeName, $e->getMessage());
        }

        // Refused before the request: relaying the server's 400 would be slower
        // and would not say which attribute.
        $this->assertCount(1, $history, 'only the initial sync may have been sent');
    }

    public function testEvaluateAbNamesTheSameAttributeEveryTime(): void
    {
        $client = $this->clientWith($this->syncBody());

        $messages = [];
        for ($i = 0; $i < 5; ++$i) {
            try {
                $client->evaluateAb(['x'], 'u', ['zebra' => 1, 'age' => 2, 'middle' => 3]);
            } catch (\InvalidArgumentException $e) {
                $messages[$e->getMessage()] = true;
            }
        }

        // PHP array order is insertion order, but a caller building attributes
        // from a loop has no order to rely on - so the check is sorted.
        $this->assertCount(1, $messages);
        $this->assertStringContainsString("'age'", (string) array_key_first($messages));
    }

    public function testEvaluateAbDropsANullAttribute(): void
    {
        $history = new RequestRecorder();
        $client = $this->recordingClient($history, [
            $this->jsonResponse(200, '{"results":{"x":true},"missing":[]}'),
        ]);

        $client->evaluateAb(['x'], 'u', ['plan' => 'pro', 'region' => null]);

        $body = json_decode((string) $this->requestAt($history, 1)->getBody(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($body);
        // Kept as "" it could satisfy an `eq ""` cohort rule; absent, it follows
        // the documented "a missing attribute does not match" path.
        $this->assertSame(['plan' => 'pro'], $body['attributes']);
    }

    public function testEvaluateAbAcceptsNoAttributes(): void
    {
        $history = new RequestRecorder();
        $client = $this->recordingClient($history, [
            $this->jsonResponse(200, '{"results":{"x":false},"missing":[]}'),
        ]);

        $this->assertSame(['x' => false], $client->evaluateAb(['x'], 'u'));

        $body = json_decode((string) $this->requestAt($history, 1)->getBody(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($body);
        $this->assertSame([], $body['attributes']);
    }

    // ── The add-on 403 ────────────────────────────────────────────────────────

    public function testEvaluateAbReportsTheAddonRejectionWithItsOwnType(): void
    {
        $client = $this->clientWith($this->syncBody(), [
            $this->jsonResponse(403, '{"error":"ab_testing_addon_not_active"}'),
        ]);

        // Typed, because a caller acts on it differently from any other failure:
        // the add-on is absent until someone buys it, so retrying is pointless.
        $this->expectException(NexusAbAddonNotAvailableException::class);
        $client->evaluateAb(['x'], 'u');
    }
}
