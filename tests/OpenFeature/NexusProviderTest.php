<?php

declare(strict_types=1);

namespace WestyxNexus\Tests\OpenFeature;

use OpenFeature\interfaces\provider\Reason;

/**
 * The provider's untargeted surface: the snapshot boolean path and the four
 * config paths.
 *
 * Per-user targeting lives in TargetingTest.
 */
class NexusProviderTest extends ProviderTestCase
{
    // ── Boolean ───────────────────────────────────────────────────────────────

    public function testResolveBooleanTrue(): void
    {
        $result = $this->provider(flags: ['dark-mode' => true])->resolveBooleanValue('dark-mode', false);
        $this->assertTrue($result->getValue());
        $this->assertSame('STATIC', $result->getReason());
        $this->assertSame('true', $result->getVariant());
        $this->assertNull($result->getError());
    }

    public function testResolveBooleanFalse(): void
    {
        $result = $this->provider(flags: ['new-ui' => false])->resolveBooleanValue('new-ui', true);
        $this->assertFalse($result->getValue());
        $this->assertSame('STATIC', $result->getReason());
        // Lowercase, not PHP's "1" / "" - the suite reports one spelling.
        $this->assertSame('false', $result->getVariant());
    }

    public function testResolveBooleanMissingReportsFlagNotFound(): void
    {
        // A mistyped flag key must be distinguishable from a flag deliberately
        // switched off.
        $result = $this->provider()->resolveBooleanValue('absent', true);
        $this->assertTrue($result->getValue());
        $this->assertSame(Reason::DEFAULT, $result->getReason());
        $this->assertNotNull($result->getError());
        $this->assertErrorCode('FLAG_NOT_FOUND', $result);
        $this->assertNull($result->getVariant());
    }

    // ── String ────────────────────────────────────────────────────────────────

    public function testResolveStringFound(): void
    {
        $result = $this->provider(configs: ['api.url' => 'https://example.com'])
            ->resolveStringValue('api.url', 'fallback');
        $this->assertSame('https://example.com', $result->getValue());
        $this->assertSame('STATIC', $result->getReason());
        $this->assertSame('https://example.com', $result->getVariant());
        $this->assertNull($result->getError());
    }

    public function testResolveStringFlagNotFound(): void
    {
        $result = $this->provider()->resolveStringValue('missing.key', 'fallback');
        $this->assertSame('fallback', $result->getValue());
        $this->assertSame(Reason::DEFAULT, $result->getReason());
        $this->assertNotNull($result->getError());
        $this->assertErrorCode('FLAG_NOT_FOUND', $result);
    }

    public function testResolveStringTypeMismatch(): void
    {
        $result = $this->provider(configs: ['count' => 42])->resolveStringValue('count', 'fallback');
        $this->assertSame('fallback', $result->getValue());
        $this->assertSame(Reason::ERROR, $result->getReason());
        $this->assertErrorCode('TYPE_MISMATCH', $result);
        // The message names what arrived, so the config is findable. It lives on
        // getResolutionErrorMessage(); this SDK's ResolutionError never passes a
        // message to the Exception it extends, so getMessage() is always empty.
        $this->assertStringContainsString('int', $this->errorMessage($result));
    }

    // ── Integer ───────────────────────────────────────────────────────────────

    public function testResolveIntegerFound(): void
    {
        $result = $this->provider(configs: ['max.retries' => 5])->resolveIntegerValue('max.retries', 3);
        $this->assertSame(5, $result->getValue());
        $this->assertSame('STATIC', $result->getReason());
        $this->assertSame('5', $result->getVariant());
        $this->assertNull($result->getError());
    }

    public function testResolveIntegerAcceptsAWholeNumberedFloat(): void
    {
        // JSON has one number type, so 5.0 is the integer 5.
        $result = $this->provider(configs: ['limit' => 5.0])->resolveIntegerValue('limit', 0);
        $this->assertSame(5, $result->getValue());
        $this->assertSame('STATIC', $result->getReason());
    }

    public function testResolveIntegerRefusesToTruncateAFraction(): void
    {
        // 2.9 is not 2. Rounding it while reporting a successful static
        // resolution would hand the caller a wrong number with nothing to
        // indicate it.
        $result = $this->provider(configs: ['timeout' => 2.9])->resolveIntegerValue('timeout', 0);
        $this->assertSame(0, $result->getValue());
        $this->assertSame(Reason::ERROR, $result->getReason());
        $this->assertErrorCode('TYPE_MISMATCH', $result);
    }

    public function testResolveIntegerRefusesANumericString(): void
    {
        // "8080" is a string config. Coercing it hides a type error in the
        // configuration behind a plausible-looking number.
        $result = $this->provider(configs: ['port' => '8080'])->resolveIntegerValue('port', 80);
        $this->assertSame(80, $result->getValue());
        $this->assertSame(Reason::ERROR, $result->getReason());
        $this->assertErrorCode('TYPE_MISMATCH', $result);
    }

    public function testResolveIntegerRefusesABoolean(): void
    {
        $result = $this->provider(configs: ['enabled' => true])->resolveIntegerValue('enabled', 7);
        $this->assertSame(7, $result->getValue());
        $this->assertSame(Reason::ERROR, $result->getReason());
        $this->assertErrorCode('TYPE_MISMATCH', $result);
    }

    public function testResolveIntegerFlagNotFound(): void
    {
        $result = $this->provider()->resolveIntegerValue('absent', 99);
        $this->assertSame(99, $result->getValue());
        $this->assertSame(Reason::DEFAULT, $result->getReason());
        $this->assertErrorCode('FLAG_NOT_FOUND', $result);
    }

    // ── Float ─────────────────────────────────────────────────────────────────

    public function testResolveFloatFound(): void
    {
        $result = $this->provider(configs: ['threshold' => 0.75])->resolveFloatValue('threshold', 0.0);
        $this->assertSame(0.75, $result->getValue());
        $this->assertSame('STATIC', $result->getReason());
        $this->assertNull($result->getError());
    }

    public function testResolveFloatWidensAnInteger(): void
    {
        $result = $this->provider(configs: ['rate' => 100])->resolveFloatValue('rate', 0.0);
        $this->assertSame(100.0, $result->getValue());
        $this->assertSame('STATIC', $result->getReason());
    }

    public function testResolveFloatRefusesANumericString(): void
    {
        $result = $this->provider(configs: ['ratio' => '1.5'])->resolveFloatValue('ratio', 0.0);
        $this->assertSame(0.0, $result->getValue());
        $this->assertSame(Reason::ERROR, $result->getReason());
        $this->assertErrorCode('TYPE_MISMATCH', $result);
    }

    public function testResolveFloatRefusesABoolean(): void
    {
        $result = $this->provider(configs: ['enabled' => false])->resolveFloatValue('enabled', 2.5);
        $this->assertSame(2.5, $result->getValue());
        $this->assertSame(Reason::ERROR, $result->getReason());
        $this->assertErrorCode('TYPE_MISMATCH', $result);
    }

    public function testResolveFloatFlagNotFound(): void
    {
        $result = $this->provider()->resolveFloatValue('missing', 1.5);
        $this->assertSame(1.5, $result->getValue());
        $this->assertSame(Reason::DEFAULT, $result->getReason());
        $this->assertErrorCode('FLAG_NOT_FOUND', $result);
    }

    // ── Object ────────────────────────────────────────────────────────────────

    public function testResolveObjectFound(): void
    {
        $data = ['host' => 'db.local', 'port' => 5432];
        $result = $this->provider(configs: ['db.config' => $data])->resolveObjectValue('db.config', []);
        $this->assertSame($data, $result->getValue());
        $this->assertSame('STATIC', $result->getReason());
        $this->assertNull($result->getError());
    }

    public function testResolveObjectCarriesNoVariant(): void
    {
        // A composite has no short semantic identifier, and serialising one
        // produces an unbounded string nobody can group by.
        $result = $this->provider(configs: ['db.config' => ['a' => 1]])->resolveObjectValue('db.config', []);
        $this->assertNull($result->getVariant());
    }

    public function testResolveObjectFlagNotFound(): void
    {
        $result = $this->provider()->resolveObjectValue('absent', ['default' => true]);
        $this->assertSame(['default' => true], $result->getValue());
        $this->assertSame(Reason::DEFAULT, $result->getReason());
        $this->assertErrorCode('FLAG_NOT_FOUND', $result);
    }

    public function testResolveObjectTypeMismatch(): void
    {
        $result = $this->provider(configs: ['setting' => 'scalar'])->resolveObjectValue('setting', []);
        $this->assertSame([], $result->getValue());
        $this->assertSame(Reason::ERROR, $result->getReason());
        $this->assertErrorCode('TYPE_MISMATCH', $result);
    }

    // ── Metadata ──────────────────────────────────────────────────────────────

    public function testMetadataName(): void
    {
        $this->assertSame('Nexus', $this->provider()->getMetadata()->getName());
    }
}
