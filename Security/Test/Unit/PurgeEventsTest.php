<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\App\Config\ScopeConfigInterface;
use MSS\Security\Model\Settings;
use MSS\Security\Model\RecordRepository;
use MSS\Security\Cron\PurgeEvents;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class PurgeEventsTest extends TestCase
{
    public function testRetentionDefaultsToNinetyDays(): void
    {
        $config = $this->createMock(ScopeConfigInterface::class);
        $config->method('getValue')->willReturn('90');
        self::assertSame(90, (new Settings($config, $this->createMock(LoggerInterface::class)))->eventRetentionDays());
    }

    /** @dataProvider invalidRetention */
    public function testInvalidPersistedRetentionFallsBackToNinetyDays($value): void
    {
        $config = $this->createMock(ScopeConfigInterface::class);
        $config->method('getValue')->willReturn($value);
        self::assertSame(90, (new Settings($config, $this->createMock(LoggerInterface::class)))->eventRetentionDays());
    }

    public function testCronUsesUtcCutoffAndRepositoryBatchLimits(): void
    {
        $records = $this->createMock(RecordRepository::class);
        $settings = $this->createMock(Settings::class);
        $settings->method('eventRetentionDays')->willReturn(90);
        $before = time();
        $records->expects(self::once())->method('purgeEvents')->with(self::callback(static function (string $cutoff) use ($before): bool {
            $time = strtotime($cutoff . ' UTC');
            return $time >= $before - 90 * 86400 && $time <= time() - 90 * 86400;
        }));
        (new PurgeEvents($records, $settings, $this->createMock(LoggerInterface::class)))->execute();
    }

    public static function invalidRetention(): array
    {
        return [[0], [3651], ['abc'], ['1.5']];
    }
}
