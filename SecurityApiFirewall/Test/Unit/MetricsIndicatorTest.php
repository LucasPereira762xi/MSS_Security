<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\Metrics\IndicatorProvider;
use MSS\SecurityApiFirewall\Model\Metrics\Report;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use PHPUnit\Framework\TestCase;

class MetricsIndicatorTest extends TestCase
{
    public function testParentIndicatorsShowReal24HourTotals(): void
    {
        $report = $this->createMock(Report::class);
        $report->expects(self::once())->method('summary')->with(24, 7200)->willReturn([
            'total' => 12, 'mss_blocked' => 2, 'would_block' => 3,
            'native_failure' => 1, 'guest' => 8, 'integration' => 2,
            'average_ms' => 15.0, 'last_seen_at' => 7199,
        ]);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(7200);
        self::assertSame([
            ['label' => 'REST requests observed (last 24h)', 'value' => '12'],
            ['label' => 'MSS blocks (last 24h)', 'value' => '2'],
            ['label' => 'Would block (last 24h)', 'value' => '3'],
        ], (new IndicatorProvider($report, $clock))->indicators());
    }
}
