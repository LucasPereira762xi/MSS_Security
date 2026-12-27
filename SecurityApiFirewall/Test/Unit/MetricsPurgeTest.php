<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Cron\PurgeMetrics;
use MSS\SecurityApiFirewall\Model\Metrics\Recorder;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class MetricsPurgeTest extends TestCase
{
    public function testExpiredMetricsPurgedInBatches(): void
    {
        $recorder = $this->createMock(Recorder::class);
        $recorder->expects(self::exactly(3))->method('purge')->with(86400)->willReturnOnConsecutiveCalls(1000, 1000, 1);
        $settings = $this->createMock(Settings::class);
        $settings->method('retentionDays')->willReturn(30);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(31 * 86400);
        (new PurgeMetrics($recorder, $settings, $clock, new NullLogger()))->execute();
    }

    public function testCleanupStopsAfterTenFullBatches(): void
    {
        $recorder = $this->createMock(Recorder::class);
        $recorder->expects(self::exactly(10))->method('purge')->with(86400)->willReturn(1000);
        $settings = $this->createMock(Settings::class);
        $settings->method('retentionDays')->willReturn(30);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(31 * 86400);
        (new PurgeMetrics($recorder, $settings, $clock, new NullLogger()))->execute();
    }
}
