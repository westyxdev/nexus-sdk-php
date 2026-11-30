<?php

declare(strict_types=1);

namespace WestyxNexus\OpenFeature;

/**
 * Holds one evaluate-ab response per (targetingKey, canonical attributes) tuple
 * for the option's TTL.
 *
 * Uses a monotonic clock (hrtime) and exploits PHP's ordered hash map for O(1)
 * FIFO eviction since every entry shares one TTL and re-inserts move to the tail.
 */
final class TargetingMemo
{
    /**
     * @var array<string, array{expiresAt: float, results: array<string, bool>}>
     */
    private array $entries = [];

    public function __construct(
        private readonly float $ttl,
        private readonly int $maxKeys,
    ) {
    }

    /**
     * The memoised result for one flag, or null when there is no live entry for
     * this (targetingKey, attributes) tuple or the entry does not carry that flag.
     *
     * @param array<string, string> $attributes
     */
    public function get(string $targetingKey, string $flagKey, array $attributes = []): ?bool
    {
        $cacheKey = self::cacheKey($targetingKey, $attributes);
        $entry = $this->entries[$cacheKey] ?? null;
        if ($entry === null) {
            return null;
        }

        if ($entry['expiresAt'] <= self::monotonicNow()) {
            unset($this->entries[$cacheKey]);

            return null;
        }

        return $entry['results'][$flagKey] ?? null;
    }

    /**
     * @param array<string, bool>   $results
     * @param array<string, string> $attributes
     */
    public function put(string $targetingKey, array $results, array $attributes = []): void
    {
        $cacheKey = self::cacheKey($targetingKey, $attributes);

        // Re-inserting an existing key moves it to the tail and must not count against the cap.
        unset($this->entries[$cacheKey]);

        if (count($this->entries) >= $this->maxKeys) {
            $this->evict(count($this->entries) - $this->maxKeys + 1);
        }

        $this->entries[$cacheKey] = [
            'expiresAt' => self::monotonicNow() + $this->ttl,
            'results' => $results,
        ];
    }

    /** Clear every memoised entry (e.g. when the client receives a newer snapshot). */
    public function clear(): void
    {
        $this->entries = [];
    }

    /** Number of identities currently held. Exposed for the tests. */
    public function size(): int
    {
        return count($this->entries);
    }

    /**
     * Drop $count oldest entries in O($count). Because every entry shares one TTL
     * and put() moves re-inserted keys to the tail, the head of the ordered map
     * is always the entry closest to (or past) expiry.
     */
    private function evict(int $count): void
    {
        while ($count > 0 && $this->entries !== []) {
            $oldest = array_key_first($this->entries);
            unset($this->entries[$oldest]);
            --$count;
        }
    }

    /**
     * Length-prefixed canonical key so attribute changes never collide or reuse stale cohorts.
     *
     * @param array<string, string> $attributes
     */
    private static function cacheKey(string $targetingKey, array $attributes): string
    {
        if ($attributes === []) {
            return hash('sha256', strlen($targetingKey) . ':' . $targetingKey . ';');
        }

        ksort($attributes, SORT_STRING);
        $buf = strlen($targetingKey) . ':' . $targetingKey . ';';
        foreach ($attributes as $k => $v) {
            $kStr = (string) $k;
            $buf .= strlen($kStr) . ':' . $kStr . '=' . strlen($v) . ':' . $v . ';';
        }

        return hash('sha256', $buf);
    }

    private static function monotonicNow(): float
    {
        return hrtime(true) / 1_000_000_000;
    }
}
