<?php

declare(strict_types=1);

namespace WestyxNexus\Tests;

use PHPUnit\Framework\TestCase;
use WestyxNexus\Cache;

class CacheTest extends TestCase
{
    private const SNAPSHOT = ['configs' => ['key' => 'val'], 'secrets' => [], 'flags' => []];

    public function testDataIsNullBeforeSet(): void
    {
        $this->assertNull((new Cache(60))->data());
    }

    public function testFreshIsNullBeforeSet(): void
    {
        $this->assertNull((new Cache(60))->fresh());
    }

    public function testDataAndFreshBothReturnTheSnapshotWhileItIsCurrent(): void
    {
        $cache = new Cache(60);
        $cache->set(self::SNAPSHOT);
        $this->assertSame(self::SNAPSHOT, $cache->data());
        $this->assertSame(self::SNAPSHOT, $cache->fresh());
    }

    public function testIsExpiredIsTrueWhenThereIsNoData(): void
    {
        $this->assertTrue((new Cache(60))->isExpired());
    }

    public function testIsExpiredIsFalseAfterSet(): void
    {
        $cache = new Cache(60);
        $cache->set(self::SNAPSHOT);
        $this->assertFalse($cache->isExpired());
    }

    /**
     * The distinction the whole cache exists for: past its TTL the snapshot is
     * stale, not gone. fresh() withholds it; data() still hands it over, which
     * is what lets a 304 and a transient failure keep serving real values.
     */
    public function testAnExpiredSnapshotIsStaleNotGone(): void
    {
        $cache = new Cache(0);
        $cache->set(self::SNAPSHOT);
        usleep(2000);

        $this->assertTrue($cache->isExpired());
        $this->assertNull($cache->fresh());
        $this->assertSame(self::SNAPSHOT, $cache->data(), 'the last known snapshot must survive its TTL');
    }

    public function testTouchRestartsTheTtlWithoutChangingTheData(): void
    {
        $cache = new Cache(60);
        $cache->set(self::SNAPSHOT);
        usleep(2000);
        $cache->touch();

        $this->assertFalse($cache->isExpired());
        $this->assertSame(self::SNAPSHOT, $cache->fresh());
    }

    public function testTouchOnAnExpiredCacheMakesItCurrentAgain(): void
    {
        $cache = new Cache(0);
        $cache->set(self::SNAPSHOT);
        usleep(2000);
        $this->assertTrue($cache->isExpired());

        $longLived = new Cache(60);
        $longLived->set(self::SNAPSHOT);
        $longLived->touch();
        $this->assertSame(self::SNAPSHOT, $longLived->fresh());
    }

    public function testEtagStoredAndRetrieved(): void
    {
        $cache = new Cache(60);
        $cache->set(self::SNAPSHOT);
        $cache->setEtag('"abc123"');
        $this->assertSame('"abc123"', $cache->getEtag());
    }
}
