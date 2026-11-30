<?php

declare(strict_types=1);

namespace WestyxNexus\OpenFeature;

/**
 * Tuning for the provider's per-user targeting.
 */
final class NexusProviderOptions
{
    /**
     * @param float $targetingTtl     seconds a memoised targeted evaluation stays fresh
     * @param int   $maxTargetingKeys distinct targeting keys held before eviction
     * @param float $addonSuppression seconds to stop calling evaluate-ab after the add-on 403, or while the environment is switched off
     *
     * @throws NexusProviderOptionsException when a value cannot work
     */
    public function __construct(
        public readonly float $targetingTtl = 30.0,
        public readonly int $maxTargetingKeys = 10000,
        public readonly float $addonSuppression = 300.0,
    ) {
        if (!is_finite($targetingTtl) || $targetingTtl <= 0) {
            throw new NexusProviderOptionsException(sprintf(
                'nexus: targetingTtl must be a finite number greater than 0, got %s - a zero, negative, or non-finite TTL breaks memo expiry',
                self::describe($targetingTtl),
            ));
        }

        if ($maxTargetingKeys < 1) {
            throw new NexusProviderOptionsException(sprintf(
                'nexus: maxTargetingKeys must be at least 1, got %d - a cap below 1 evicts every entry as soon as it is stored, disabling the memo',
                $maxTargetingKeys,
            ));
        }

        if (!is_finite($addonSuppression) || $addonSuppression < 0) {
            throw new NexusProviderOptionsException(sprintf(
                'nexus: addonSuppression must be a finite number not less than 0, got %s - a negative or non-finite suppression window breaks throttling',
                self::describe($addonSuppression),
            ));
        }
    }

    /** Formats a float without the trailing noise of a plain cast. */
    private static function describe(float $value): string
    {
        if (is_nan($value)) {
            return 'NAN';
        }
        if (is_infinite($value)) {
            return $value < 0 ? '-INF' : 'INF';
        }

        return rtrim(rtrim(sprintf('%.6F', $value), '0'), '.') ?: '0';
    }
}
