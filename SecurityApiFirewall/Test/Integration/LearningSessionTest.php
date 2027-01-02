<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\Learning\Session;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class LearningSessionTest extends TestCase
{
    public function testStartEndAndExpiryNeverEnableEnforcement(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $table = $db->quoteIdentifier($resource->getTableName('mss_api_firewall_learning_run'));
        $db->query('CREATE TEMPORARY TABLE ' . $table . ' (run_id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            status VARCHAR(16) NOT NULL, active_slot SMALLINT UNSIGNED NULL UNIQUE,
            started_at INT UNSIGNED NOT NULL, ends_at INT UNSIGNED NOT NULL,
            ended_at INT UNSIGNED NULL, started_by INT UNSIGNED NULL, ended_by INT UNSIGNED NULL) ENGINE=InnoDB');
        try {
            $enabled = false;
            $observe = false;
            $settings = $this->createMock(Settings::class);
            $settings->method('isLearningEnabled')->willReturnCallback(static function () use (&$enabled): bool {
                return $enabled;
            });
            $settings->method('setLearningEnabled')->willReturnCallback(static function (bool $value) use (&$enabled): void {
                $enabled = $value;
            });
            $settings->method('setObserve')->willReturnCallback(static function (bool $value) use (&$observe): void {
                $observe = $value;
            });
            $clock = $this->createMock(Clock::class);
            $now = 7200;
            $clock->method('now')->willReturnCallback(static function () use (&$now): int { return $now; });
            $session = new Session($resource, $settings, $clock);
            $id = $session->start(7, 9);
            self::assertSame($id, $session->activeId());
            self::assertSame($id, (int) $session->recent()[0]['run_id']);
            self::assertSame(7200 + 7 * 86400, $session->status()['ends_at']);
            $now += 7 * 86400;
            self::assertNull($session->activeId());
            self::assertTrue($session->finishExpired());
            self::assertFalse($enabled);
            self::assertTrue($observe);
            self::assertSame('expired', $session->status()['status']);
            $second = $session->start(2, 9);
            self::assertSame($second, $session->activeId());
            self::assertTrue($session->finish(9));
            self::assertNull($session->activeId());
            self::assertSame('ended', $session->status()['status']);
            self::assertSame(9, (int) $session->status()['ended_by']);
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $table);
        }
    }
}
