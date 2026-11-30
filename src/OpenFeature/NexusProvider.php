<?php

declare(strict_types=1);

namespace WestyxNexus\OpenFeature;

use OpenFeature\implementation\provider\AbstractProvider;
use OpenFeature\implementation\provider\ResolutionDetailsBuilder;
use OpenFeature\implementation\provider\ResolutionError;
use OpenFeature\interfaces\flags\EvaluationContext;
use OpenFeature\interfaces\provider\ErrorCode;
use OpenFeature\interfaces\provider\Reason;
use OpenFeature\interfaces\provider\ResolutionDetails;
use WestyxNexus\Exceptions\NexusAbAddonNotAvailableException;
use WestyxNexus\Exceptions\NexusBillingException;
use WestyxNexus\Exceptions\NexusEnvironmentDisabledException;
use WestyxNexus\Exceptions\NexusException;
use WestyxNexus\Exceptions\NexusServiceLockedException;
use WestyxNexus\Exceptions\NexusSessionExpiredException;
use WestyxNexus\Exceptions\NexusTenantDeletedException;
use WestyxNexus\Exceptions\NexusUnauthorizedException;
use WestyxNexus\NexusClient;
use WestyxNexus\Support\SafeLog;

/**
 * OpenFeature provider for Westyx Nexus.
 */
class NexusProvider extends AbstractProvider
{
    protected static string $NAME = 'Nexus';

    /** The endpoint accepts at most 200 keys per request, so a larger flag set is split. */
    private const MAX_KEYS_PER_REQUEST = 200;

    private const REASON_STATIC = 'STATIC';
    private const REASON_CACHED = 'CACHED';
    private const REASON_STALE = 'STALE';

    /**
     * Sentinel used to distinguish "key not present" from a null config value.
     */
    private readonly \stdClass $missing;

    private readonly NexusProviderOptions $options;

    private readonly TargetingMemo $memo;

    /** Monotonic timestamp until which evaluate-ab is not called, or null. */
    private ?float $addonSuppressedUntil = null;

    /** Monotonic timestamp until which evaluate-ab is not called because the environment is off, or null. */
    private ?float $environmentHeldUntil = null;

    private bool $environmentDisabledReported = false;

    /** Monotonic timestamp until which evaluate-ab is not called because the service is locked (HTTP 423), or null. */
    private ?float $serviceLockedUntil = null;

    private bool $serviceLockedReported = false;

    /** Last observed snapshot generation from NexusClient; changes clear memo & holds. */
    private int $lastSnapshotGeneration = -1;

    public function __construct(
        private readonly NexusClient $client,
        ?NexusProviderOptions $options = null,
    ) {
        $this->missing = new \stdClass();
        $this->options = $options ?? new NexusProviderOptions();
        $this->memo = new TargetingMemo($this->options->targetingTtl, $this->options->maxTargetingKeys);
    }

    // ── Boolean: the only type with a per-user dimension ──────────────────────

    public function resolveBooleanValue(string $flagKey, bool $defaultValue, ?EvaluationContext $context = null): ResolutionDetails
    {
        $snapshot = $this->client->findFlag($flagKey);
        $this->syncGeneration();

        if ($snapshot === null) {
            return $this->flagNotFound($defaultValue, $flagKey);
        }

        $targetingKey = $context?->getTargetingKey();
        if ($targetingKey === null || $targetingKey === '') {
            return $this->boolean($snapshot, self::REASON_STATIC);
        }

        $attributes = $context !== null ? $this->attributes($context) : [];

        $cached = $this->memo->get($targetingKey, $flagKey, $attributes);
        if ($cached !== null) {
            return $this->boolean($cached, self::REASON_CACHED);
        }

        if ($this->addonSuppressed()) {
            return $this->boolean($snapshot, self::REASON_STATIC);
        }
        if ($this->isTargetHeld()) {
            return $this->boolean($snapshot, self::REASON_STALE);
        }

        $keys = array_keys($this->client->getAllFlags());
        if ($keys === []) {
            return $this->boolean($snapshot, self::REASON_STATIC);
        }

        try {
            $results = $this->evaluate($keys, $targetingKey, $attributes);
        } catch (NexusException $e) {
            return $this->handleTargetedError($flagKey, $snapshot, $e);
        }

        // Any success clears all throttles.
        $this->addonSuppressedUntil = null;
        $this->environmentHeldUntil = null;
        $this->environmentDisabledReported = false;
        $this->serviceLockedUntil = null;
        $this->serviceLockedReported = false;
        $this->memo->put($targetingKey, $results, $attributes);

        return $this->boolean($results[$flagKey] ?? $snapshot, Reason::TARGETING_MATCH);
    }

    private function syncGeneration(): void
    {
        $generation = $this->client->snapshotGeneration();
        if ($this->lastSnapshotGeneration !== -1 && $generation !== $this->lastSnapshotGeneration) {
            $this->memo->clear();
            $this->environmentHeldUntil = null;
            $this->environmentDisabledReported = false;
            $this->serviceLockedUntil = null;
            $this->serviceLockedReported = false;
        }
        $this->lastSnapshotGeneration = $generation;
    }

    private function isTargetHeld(): bool
    {
        $now = self::monotonicNow();

        return ($this->serviceLockedUntil !== null && $this->serviceLockedUntil > $now)
            || ($this->environmentHeldUntil !== null && $this->environmentHeldUntil > $now);
    }

    private function handleTargetedError(string $flagKey, bool $snapshot, NexusException $e): ResolutionDetails
    {
        // Fail-closed auth, billing, session, and tenant-deletion errors must not downgrade to STALE.
        if (
            $e instanceof NexusUnauthorizedException
            || $e instanceof NexusBillingException
            || $e instanceof NexusSessionExpiredException
            || $e instanceof NexusTenantDeletedException
        ) {
            throw $e;
        }

        if ($e instanceof NexusAbAddonNotAvailableException) {
            $this->addonSuppressedUntil = self::monotonicNow() + $this->options->addonSuppression;
            SafeLog::debug($this->logger, 'nexus: AB Testing add-on not available, serving flags from the snapshot', [
                'flag' => $flagKey,
                'suppressed_for_seconds' => $this->options->addonSuppression,
            ]);

            return $this->boolean($snapshot, self::REASON_STATIC);
        }

        if ($e instanceof NexusEnvironmentDisabledException) {
            $this->environmentHeldUntil = self::monotonicNow() + $this->options->addonSuppression;
            if (!$this->environmentDisabledReported) {
                $this->environmentDisabledReported = true;
                SafeLog::warning($this->logger, 'nexus: the environment is switched off in the Nexus console, serving the snapshot as stale', [
                    'flag' => $flagKey,
                    'held_for_seconds' => $this->options->addonSuppression,
                ]);
            }
        } elseif ($e instanceof NexusServiceLockedException) {
            $this->serviceLockedUntil = self::monotonicNow() + $this->options->addonSuppression;
            if (!$this->serviceLockedReported) {
                $this->serviceLockedReported = true;
                SafeLog::warning($this->logger, 'nexus: the service is locked in the Nexus console (HTTP 423), serving the snapshot as stale', [
                    'flag' => $flagKey,
                    'held_for_seconds' => $this->options->addonSuppression,
                ]);
            }
        } else {
            SafeLog::warning($this->logger, 'nexus: targeted evaluation failed, serving the snapshot as stale', [
                'flag' => $flagKey,
                'error' => $e->getMessage(),
            ]);
        }

        return $this->boolean($snapshot, self::REASON_STALE);
    }

    // ── Configs: no per-user dimension in Nexus ───────────────────────────────

    public function resolveStringValue(string $flagKey, string $defaultValue, ?EvaluationContext $context = null): ResolutionDetails
    {
        $raw = $this->client->getConfig($flagKey, $this->missing);
        if ($raw === $this->missing) {
            return $this->flagNotFound($defaultValue, $flagKey);
        }
        if (!is_string($raw)) {
            return $this->typeMismatch($defaultValue, $flagKey, 'string', $raw);
        }

        return (new ResolutionDetailsBuilder())
            ->withValue($raw)
            ->withReason(self::REASON_STATIC)
            ->withVariant($raw)
            ->build();
    }

    public function resolveIntegerValue(string $flagKey, int $defaultValue, ?EvaluationContext $context = null): ResolutionDetails
    {
        $raw = $this->client->getConfig($flagKey, $this->missing);
        if ($raw === $this->missing) {
            return $this->flagNotFound($defaultValue, $flagKey);
        }

        // Strict range check prevents float-to-int overflow UB / PHP 8.5 E_WARNING.
        // Note: (float) PHP_INT_MAX rounds up to 2^63 (9223372036854775808.0), so strict < 2^63 is required.
        if (is_int($raw)) {
            $value = $raw;
        } elseif (
            is_float($raw)
            && is_finite($raw)
            && $raw === floor($raw)
            && $raw >= (float) PHP_INT_MIN
            && $raw < 9223372036854775808.0
            && (float) (int) $raw === $raw
        ) {
            $value = (int) $raw;
        } else {
            return $this->typeMismatch($defaultValue, $flagKey, 'integer', $raw);
        }

        return (new ResolutionDetailsBuilder())
            ->withValue($value)
            ->withReason(self::REASON_STATIC)
            ->withVariant((string) $value)
            ->build();
    }

    public function resolveFloatValue(string $flagKey, float $defaultValue, ?EvaluationContext $context = null): ResolutionDetails
    {
        $raw = $this->client->getConfig($flagKey, $this->missing);
        if ($raw === $this->missing) {
            return $this->flagNotFound($defaultValue, $flagKey);
        }

        if (is_float($raw)) {
            $value = $raw;
        } elseif (is_int($raw)) {
            $value = (float) $raw;
        } else {
            return $this->typeMismatch($defaultValue, $flagKey, 'float', $raw);
        }

        return (new ResolutionDetailsBuilder())
            ->withValue($value)
            ->withReason(self::REASON_STATIC)
            ->withVariant((string) $value)
            ->build();
    }

    /**
     * @param mixed[] $defaultValue
     */
    public function resolveObjectValue(string $flagKey, array $defaultValue, ?EvaluationContext $context = null): ResolutionDetails
    {
        $raw = $this->client->getConfig($flagKey, $this->missing);
        if ($raw === $this->missing) {
            return $this->flagNotFound($defaultValue, $flagKey);
        }
        if (!is_array($raw)) {
            return $this->typeMismatch($defaultValue, $flagKey, 'object', $raw);
        }

        return (new ResolutionDetailsBuilder())
            ->withValue($raw)
            ->withReason(self::REASON_STATIC)
            ->build();
    }

    // ── Internals ─────────────────────────────────────────────────────────────

    /**
     * @param string[]              $keys
     * @param array<string, string> $attributes
     *
     * @return array<string, bool>
     *
     * @throws NexusException
     */
    private function evaluate(array $keys, string $targetingKey, array $attributes): array
    {
        $results = [];
        foreach (array_chunk($keys, self::MAX_KEYS_PER_REQUEST) as $chunk) {
            foreach ($this->client->evaluateAb($chunk, $targetingKey, $attributes) as $key => $value) {
                $results[$key] = $value;
            }
        }

        return $results;
    }

    /**
     * @return array<string, string>
     */
    private function attributes(EvaluationContext $context): array
    {
        $attributes = [];
        foreach ($context->getAttributes()->toArray() as $key => $value) {
            $key = (string) $key;

            if ($key === 'targetingKey') {
                continue;
            }

            if (!is_string($value)) {
                SafeLog::debug($this->logger, 'nexus: dropping a non-string targeting attribute', [
                    'attribute' => $key,
                    'type' => get_debug_type($value),
                ]);

                continue;
            }

            $attributes[$key] = $value;
        }

        return $attributes;
    }

    private function addonSuppressed(): bool
    {
        if ($this->addonSuppressedUntil === null) {
            return false;
        }

        if ($this->addonSuppressedUntil > self::monotonicNow()) {
            return true;
        }

        $this->addonSuppressedUntil = null;

        return false;
    }

    private static function monotonicNow(): float
    {
        return hrtime(true) / 1_000_000_000;
    }

    private function boolean(bool $value, string $reason): ResolutionDetails
    {
        return (new ResolutionDetailsBuilder())
            ->withValue($value)
            ->withReason($reason)
            ->withVariant($value ? 'true' : 'false')
            ->build();
    }

    /** @param array<mixed>|bool|float|int|string|null $default */
    private function flagNotFound(array|bool|float|int|string|null $default, string $key): ResolutionDetails
    {
        return (new ResolutionDetailsBuilder())
            ->withValue($default)
            ->withReason(Reason::DEFAULT)
            ->withError(new ResolutionError(ErrorCode::FLAG_NOT_FOUND(), "Flag '{$key}' not found"))
            ->build();
    }

    /** @param array<mixed>|bool|float|int|string|null $default */
    private function typeMismatch(array|bool|float|int|string|null $default, string $key, string $expected, mixed $actual): ResolutionDetails
    {
        return (new ResolutionDetailsBuilder())
            ->withValue($default)
            ->withReason(Reason::ERROR)
            ->withError(new ResolutionError(
                ErrorCode::TYPE_MISMATCH(),
                "Config '{$key}' is not a {$expected}, it is a " . get_debug_type($actual),
            ))
            ->build();
    }
}
