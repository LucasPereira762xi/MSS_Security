<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Cron\PurgeBlockedHistory;
use MSS\SecurityApiFirewall\Model\History\Recorder;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class HistoryPurgeTest extends TestCase
{
    public function testRetentionPurgesInBoundedBatches(): void
    {
        $recorder = $this->createMock(Recorder::class);
        $recorder->expects(self::exactly(2))->method('purge')
            ->with('1970-02-01 00:00:00')->willReturnOnConsecutiveCalls(1000, 1);
        $settings = $this->createMock(Settings::class);
        $settings->method('historyRetentionDays')->willReturn(30);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(61 * 86400);
        (new PurgeBlockedHistory($recorder, $settings, $clock, new NullLogger()))->execute();
    }
}
