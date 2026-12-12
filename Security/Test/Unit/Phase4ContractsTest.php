<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use MSS\Security\Api\IndicatorProviderInterface;
use MSS\Security\Model\OverviewData;
use MSS\Security\Model\RecordInput;
use PHPUnit\Framework\TestCase;

class Phase4ContractsTest extends TestCase
{
    public function testOverviewIsEmptyWithoutProvidersAndAcceptsRealIndicators(): void
    {
        self::assertSame([], (new OverviewData())->indicators());
        $provider = new class implements IndicatorProviderInterface {
            public function indicators(): array { return [['label' => 'Blocked requests', 'value' => '3']]; }
        };
        self::assertSame([['source' => 'Example', 'label' => 'Blocked requests', 'value' => '3']],
            (new OverviewData(['Example' => $provider]))->indicators());
    }

    public function testRecordInputRejectsUntrustedOrOversizedContent(): void
    {
        $input = new RecordInput();
        self::assertSame('warning', $input->event('Example', 'blocked', 'A request was blocked', 'warning')['severity']);
        $this->expectException(\InvalidArgumentException::class);
        $input->notification('Example', 'Title', '<script>alert(1)</script>', 'critical');
    }

    public function testEventFiltersConstrainPageAndRejectMalformedDates(): void
    {
        $input = new RecordInput();
        self::assertSame(['page' => 1, 'source' => '', 'severity' => '', 'from' => '', 'to' => '', 'type' => ''],
            $input->filters(['page' => '-3', 'source' => ['bad']]));
        self::assertSame('2026-12-01', $input->filters(['from' => '2026-12-01'])['from']);
        self::assertSame('', $input->filters(['from' => '2026-12-99'])['from']);
    }
}
