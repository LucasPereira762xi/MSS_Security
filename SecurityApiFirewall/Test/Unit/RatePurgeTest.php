<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Cron\PurgeRateBuckets;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\RateLimit\Counter;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class RatePurgeTest extends TestCase
{
    public function testCleanupContinuesUntilAllExpiredBucketsAreRemoved(): void
    {
        $counter = $this->createMock(Counter::class);
        $counter->expects(self::exactly(12))->method('purgeExpired')->with(3600)
            ->willReturnOnConsecutiveCalls(...array_merge(array_fill(0, 11, 1000), [0]));
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(7200);

        (new PurgeRateBuckets($counter, $clock, new NullLogger()))->execute();
    }
}
