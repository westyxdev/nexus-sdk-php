<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\OpenFeature;

use OpenFeature\implementation\flags\Attributes;
use OpenFeature\implementation\flags\EvaluationContext;
use OpenFeature\interfaces\provider\Reason;
use WestyxNexus\Exceptions\NexusAbAddonNotAvailableException;
use WestyxNexus\Exceptions\NexusEnvironmentDisabledException;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\OpenFeature\NexusProviderOptions;
use WestyxNexus\OpenFeature\NexusProviderOptionsException;
use WestyxNexus\Tests\Support\CapturingLogger;

/**
 * Per-user targeting in NexusProvider.
 *
 * Every reason in the contract is pinned here, because the reason is what a
 * consumer switches on: TARGETING_MATCH after a call, CACHED from the memo,
 * STATIC without an identity or when the add-on is absent, STALE on a transport
 * failure, and DEFAULT + FLAG_NOT_FOUND for a key the snapshot does not have.
 */
class TargetingTest extends ProviderTestCase
{
    /**
     * @param array<string, array<mixed>|bool|\DateTime|float|int|string|null> $attributes
     */
    private function context(string $targetingKey = 'user-1', array $attributes = ['plan' => 'pro']): EvaluationContext
    {
        return new EvaluationContext($targetingKey, new Attributes($attributes));
    }

    // ── The call, and what it reports ─────────────────────────────────────────

    public function testATargetedEvaluationCallsTheEndpointAndReportsTargetingMatch(): void
    {
        $provider = $this->provider(flags: ['beta' => false], abResults: ['beta' => true]);

        $result = $provider->resolveBooleanValue('beta', false, $this->context());

        $this->assertTrue($result->getValue());
        $this->assertSame(Reason::TARGETING_MATCH, $result->getReason());
        $this->assertSame('true', $result->getVariant());
        $this->assertNull($result->getError());

        [$keys, $userId, $attributes] = $this->abCalls[0];
        $this->assertSame(['beta'], $keys);
        $this->assertSame('user-1', $userId);
        $this->assertSame(['plan' => 'pro'], $attributes);
    }

    public function testNoTargetingKeyMeansTheSnapshotAndNoCall(): void
    {
        $provider = $this->provider(flags: ['beta' => true], abResults: ['beta' => false]);

        $result = $provider->resolveBooleanValue('beta', false, new EvaluationContext(null, new Attributes([])));

        $this->assertTrue($result->getValue());
        $this->assertSame('STATIC', $result->getReason());
        $this->assertSame([], $this->abCalls);
    }

    public function testAnAbsentContextMeansTheSnapshot(): void
    {
        $result = $this->provider(flags: ['beta' => true])->resolveBooleanValue('beta', false);

        $this->assertTrue($result->getValue());
        $this->assertSame('STATIC', $result->getReason());
        $this->assertSame([], $this->abCalls);
    }

    public function testAKeyAbsentFromTheSnapshotIsNeverSent(): void
    {
        $provider = $this->provider(flags: ['beta' => true]);

        $result = $provider->resolveBooleanValue('no-such-flag', true, $this->context());

        // Sending it would come back false - the endpoint answers false for a key
        // it does not know - and that would override the caller's true default
        // while claiming a successful targeted evaluation.
        $this->assertTrue($result->getValue());
        $this->assertSame(Reason::DEFAULT, $result->getReason());
        $this->assertNotNull($result->getError());
        $this->assertErrorCode('FLAG_NOT_FOUND', $result);
        $this->assertSame([], $this->abCalls);
    }

    public function testOneRequestServesEveryKnownFlagAndTheRestAreMemoised(): void
    {
        $provider = $this->provider(
            flags: ['a' => false, 'b' => false, 'c' => false],
            abResults: ['a' => true, 'b' => true, 'c' => false],
        );

        $first = $provider->resolveBooleanValue('a', false, $this->context());
        $second = $provider->resolveBooleanValue('b', false, $this->context());
        $third = $provider->resolveBooleanValue('c', true, $this->context());

        $this->assertSame(Reason::TARGETING_MATCH, $first->getReason());
        $this->assertTrue($second->getValue());
        $this->assertSame('CACHED', $second->getReason());
        // A memoised false is still a memoised answer, not a miss.
        $this->assertFalse($third->getValue());
        $this->assertSame('CACHED', $third->getReason());
        $this->assertCount(1, $this->abCalls);
        $this->assertSame(['a', 'b', 'c'], $this->abCalls[0][0]);
    }

    public function testTwoIdentitiesDoNotShareAMemoEntry(): void
    {
        $provider = $this->provider(flags: ['beta' => false], abResults: ['beta' => true]);

        $provider->resolveBooleanValue('beta', false, $this->context('user-1'));
        $provider->resolveBooleanValue('beta', false, $this->context('user-2'));

        $this->assertCount(2, $this->abCalls);
        $this->assertSame('user-2', $this->abCalls[1][1]);
    }

    public function testTheMemoExpires(): void
    {
        $provider = $this->provider(
            flags: ['beta' => false],
            abResults: ['beta' => true],
            options: new NexusProviderOptions(targetingTtl: 0.05),
        );

        $provider->resolveBooleanValue('beta', false, $this->context());
        usleep(80_000);
        $provider->resolveBooleanValue('beta', false, $this->context());

        $this->assertCount(2, $this->abCalls);
    }

    public function testAFlagSetOverTheCapIsChunked(): void
    {
        $flags = [];
        for ($i = 0; $i < 450; ++$i) {
            $flags[sprintf('flag_%03d', $i)] = false;
        }
        $provider = $this->provider(flags: $flags);

        $provider->resolveBooleanValue('flag_000', false, $this->context());

        // 450 keys against the endpoint's 200-key limit: 200 + 200 + 50.
        $this->assertCount(3, $this->abCalls);
        $this->assertSame([200, 200, 50], array_map(static fn (array $c): int => count($c[0]), $this->abCalls));
    }

    // ── Failure modes ─────────────────────────────────────────────────────────

    public function testATransportFailureServesTheSnapshotAsStaleWithoutAnError(): void
    {
        $provider = $this->provider(
            flags: ['beta' => true],
            abError: new NexusException('nexus: evaluateAb request failed'),
        );

        $result = $provider->resolveBooleanValue('beta', false, $this->context());

        // The specification makes an error resolution return the caller's default,
        // which would report false for a flag that is genuinely on.
        $this->assertTrue($result->getValue());
        $this->assertSame('STALE', $result->getReason());
        $this->assertNull($result->getError());
    }

    public function testTheAddonRejectionReportsStaticAndStopsCallingForTheWindow(): void
    {
        $provider = $this->provider(
            flags: ['beta' => true],
            abError: new NexusAbAddonNotAvailableException(),
        );

        $first = $provider->resolveBooleanValue('beta', false, $this->context());
        $second = $provider->resolveBooleanValue('beta', false, $this->context());

        // For a project without the add-on the snapshot is authoritative, so this
        // is a normal static resolution rather than a degraded one.
        $this->assertTrue($first->getValue());
        $this->assertSame('STATIC', $first->getReason());
        $this->assertSame('STATIC', $second->getReason());
        $this->assertCount(1, $this->abCalls, 'the second evaluation must be suppressed');
    }

    public function testTheAddonSuppressionExpiresRatherThanLatching(): void
    {
        $provider = $this->provider(
            flags: ['beta' => true],
            abError: new NexusAbAddonNotAvailableException(),
            options: new NexusProviderOptions(addonSuppression: 0.05),
        );

        $provider->resolveBooleanValue('beta', false, $this->context());
        usleep(80_000);
        $provider->resolveBooleanValue('beta', false, $this->context());

        // Buying the add-on has to take effect without restarting the process.
        $this->assertCount(2, $this->abCalls);
    }

    public function testASwitchedOffEnvironmentServesStaleAndStopsCallingForTheWindow(): void
    {
        $logger = new CapturingLogger();
        $provider = $this->provider(
            flags: ['beta' => true],
            abError: new NexusEnvironmentDisabledException('evaluateAb'),
        );
        $provider->setLogger($logger);

        $first = $provider->resolveBooleanValue('beta', false, $this->context('user-1'));
        $second = $provider->resolveBooleanValue('beta', false, $this->context('user-2'));

        $this->assertTrue($first->getValue());
        $this->assertSame('STALE', $first->getReason());
        $this->assertSame('STALE', $second->getReason());
        $this->assertNull($second->getError());
        $this->assertCount(1, $this->abCalls, 'a new identity must not call the endpoint again');
        $this->assertCount(1, $logger->messagesAt('warning'));
    }

    public function testTheEnvironmentHoldExpiresAndWarnsOnlyOnceUntilASuccess(): void
    {
        $logger = new CapturingLogger();
        $provider = $this->provider(
            flags: ['beta' => true],
            abError: new NexusEnvironmentDisabledException('evaluateAb'),
            options: new NexusProviderOptions(addonSuppression: 0.05),
        );
        $provider->setLogger($logger);

        $provider->resolveBooleanValue('beta', false, $this->context('user-1'));
        usleep(80_000);
        $provider->resolveBooleanValue('beta', false, $this->context('user-2'));

        $this->assertCount(2, $this->abCalls);
        $this->assertCount(1, $logger->messagesAt('warning'));
    }

    // ── Attributes ────────────────────────────────────────────────────────────

    public function testANonStringContextAttributeIsDroppedNotStringified(): void
    {
        $provider = $this->provider(flags: ['beta' => false], abResults: ['beta' => true]);

        $provider->resolveBooleanValue('beta', false, $this->context(attributes: [
            'plan' => 'pro',
            'age' => 30,
            'beta' => true,
            'tags' => ['a', 'b'],
            'region' => null,
        ]));

        // No conversion is lossless, and a coerced value that matches no cohort
        // rule is harder to diagnose than an absent one.
        $this->assertSame(['plan' => 'pro'], $this->abCalls[0][2]);
    }

    public function testTheTargetingKeyIsNotAlsoSentAsAnAttribute(): void
    {
        $provider = $this->provider(flags: ['beta' => false]);

        $provider->resolveBooleanValue('beta', false, $this->context(attributes: ['targetingKey' => 'user-1']));

        $this->assertSame('user-1', $this->abCalls[0][1]);
        $this->assertSame([], $this->abCalls[0][2]);
    }

    // ── Options ───────────────────────────────────────────────────────────────

    /**
     * @return iterable<string, array{array<string, float|int>, string}>
     */
    public static function badOptions(): iterable
    {
        yield 'zero ttl' => [['targetingTtl' => 0.0], 'targetingTtl'];
        yield 'negative ttl' => [['targetingTtl' => -1.0], 'targetingTtl'];
        yield 'zero cap' => [['maxTargetingKeys' => 0], 'maxTargetingKeys'];
        yield 'negative suppression' => [['addonSuppression' => -1.0], 'addonSuppression'];
    }

    /**
     * @param array<string, float|int> $arguments
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('badOptions')]
    public function testAnOptionThatCannotWorkIsRejectedByName(array $arguments, string $named): void
    {
        $this->expectException(NexusProviderOptionsException::class);
        $this->expectExceptionMessageMatches('/' . preg_quote($named, '/') . '/');

        new NexusProviderOptions(...$arguments);
    }

    public function testTheTargetingKeyCapEvictsRatherThanGrowing(): void
    {
        $provider = $this->provider(
            flags: ['beta' => false],
            abResults: ['beta' => true],
            options: new NexusProviderOptions(maxTargetingKeys: 2),
        );

        foreach (['u1', 'u2', 'u3'] as $user) {
            $provider->resolveBooleanValue('beta', false, $this->context($user));
        }

        // u1 was evicted when u3 arrived, so asking for it again costs a request.
        $before = count($this->abCalls);
        $provider->resolveBooleanValue('beta', false, $this->context('u1'));
        $this->assertCount($before + 1, $this->abCalls);
    }
}
