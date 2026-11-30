<?php

declare(strict_types=1);

namespace WestyxNexus;

/**
 * In-memory TTL cache for the /v1/sync payload.
 *
 * "Present" and "fresh" are two different questions and the cache answers them
 * separately. A snapshot that has outlived its TTL is stale, not gone: it is
 * still the last thing the server said, and it is what the SDK serves while a
 * refresh is attempted, what a 304 Not Modified confirms is still current, and
 * what a read falls back to when the network is briefly unavailable. Collapsing
 * the two - returning nothing once the TTL elapses - turns every 304 and every
 * transient failure into an empty configuration.
 *
 * Not thread-safe; PHP-FPM is request-scoped, and a CLI worker is single
 * threaded.
 */
final class Cache
{
    /** @var \WeakMap<self, array<mixed>> not a property, so var_export finds nothing */
    private static \WeakMap $snapshots;

    private ?float $expiresAt = null;

    private ?string $etag = null;

    public function __construct(private readonly int $ttlSeconds)
    {
        self::$snapshots ??= new \WeakMap();
    }

    /**
     * The last snapshot the server sent, whether or not it is still fresh.
     *
     * @return array<mixed>|null
     */
    public function data(): ?array
    {
        return self::$snapshots[$this] ?? null;
    }

    /**
     * The snapshot, but only while it is within its TTL.
     *
     * @return array<mixed>|null
     */
    public function fresh(): ?array
    {
        return $this->isExpired() ? null : $this->data();
    }

    /**
     * @param array<mixed> $data
     */
    public function set(#[\SensitiveParameter] array $data): void
    {
        self::$snapshots[$this] = $data;
        $this->touch();
    }

    /**
     * Restart the TTL window without altering the data. This is what a 304 Not
     * Modified means: the snapshot already held is still current.
     */
    public function touch(): void
    {
        $this->expiresAt = (hrtime(true) / 1_000_000_000) + $this->ttlSeconds;
    }

    /** True when there is no snapshot at all, or the one held is past its TTL. */
    public function isExpired(): bool
    {
        if ($this->data() === null || $this->expiresAt === null) {
            return true;
        }

        return (hrtime(true) / 1_000_000_000) > $this->expiresAt;
    }

    public function getEtag(): ?string
    {
        return $this->etag;
    }

    public function setEtag(?string $etag): void
    {
        $this->etag = $etag;
    }

    public function __clone(): void
    {
        throw new \LogicException('nexus: Cache cannot be cloned');
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        $data = $this->data();

        return [
            'ttlSeconds' => $this->ttlSeconds,
            'expiresAt' => $this->expiresAt,
            'etag' => $this->etag,
            'configs' => is_array($data['configs'] ?? null) ? count($data['configs']) : 0,
            'flags' => is_array($data['flags'] ?? null) ? count($data['flags']) : 0,
            'secrets' => is_array($data['secrets'] ?? null) ? count($data['secrets']) : 0,
        ];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        return $this->__debugInfo();
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('nexus: Cache cannot be unserialized');
    }
}
