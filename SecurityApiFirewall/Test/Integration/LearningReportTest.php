<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\Learning\Report;
use PHPUnit\Framework\TestCase;

class LearningReportTest extends TestCase
{
    public function testFailedOnlyTrafficIsNotSuccessfulUseAndHourlyPeakIsVisible(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $table = $db->quoteIdentifier($resource->getTableName('mss_api_firewall_learning_hour'));
        $db->query('CREATE TEMPORARY TABLE ' . $table . ' (sample_key VARCHAR(64) NOT NULL PRIMARY KEY,
            run_id INT UNSIGNED NOT NULL, hour_start INT UNSIGNED NOT NULL, protocol VARCHAR(16) NOT NULL,
            route_template VARCHAR(1024) NOT NULL, http_method VARCHAR(16) NOT NULL,
            actor_type VARCHAR(16) NOT NULL, integration_id INT UNSIGNED NOT NULL,
            outcome VARCHAR(20) NOT NULL, request_count BIGINT UNSIGNED NOT NULL,
            first_seen_at INT UNSIGNED NOT NULL, last_seen_at INT UNSIGNED NOT NULL) ENGINE=InnoDB');
        try {
            foreach ([
                ['a', '/V1/failed', 'native_failure', 'guest', 30, 3600],
                ['b', '/V1/live', 'native_success', 'guest', 12, 3600],
                ['c', '/V1/live', 'native_success', 'customer', 10, 7200],
                ['d', '/V1/live', 'would_block', 'guest', 8, 7200],
            ] as [$key, $route, $outcome, $actor, $count, $hour]) {
                $db->insert($resource->getTableName('mss_api_firewall_learning_hour'), [
                    'sample_key' => $key, 'run_id' => 5, 'hour_start' => $hour,
                    'protocol' => 'rest', 'route_template' => $route, 'http_method' => 'GET',
                    'actor_type' => $actor, 'integration_id' => 0, 'outcome' => $outcome,
                    'request_count' => $count, 'first_seen_at' => $hour,
                    'last_seen_at' => $hour + 10,
                ]);
            }
            $db->insert($resource->getTableName('mss_api_firewall_learning_hour'), [
                'sample_key' => 'e', 'run_id' => 5, 'hour_start' => 7200,
                'protocol' => 'rest', 'route_template' => '/V1/integration',
                'http_method' => 'POST', 'actor_type' => 'integration',
                'integration_id' => 42, 'outcome' => 'native_success',
                'request_count' => 1, 'first_seen_at' => 7201, 'last_seen_at' => 7202,
            ]);
            $report = new Report($resource);
            $summary = $report->summary(5);
            self::assertSame(30, $summary['native_failure']);
            self::assertSame(23, $summary['native_success']);
            self::assertSame(8, $summary['would_block']);
            $usage = $report->usage(5);
            self::assertSame(0, $usage['rest|/V1/failed|GET']['success']);
            self::assertSame(30, $usage['rest|/V1/live|GET']['success']);
            self::assertSame(18, $usage['rest|/V1/live|GET']['peak_hour']);
            self::assertSame(20, $usage['rest|/V1/live|GET']['guest_success']);
            self::assertSame([42], $usage['rest|/V1/integration|POST']['integration_ids']);
            self::assertSame(7201, $usage['rest|/V1/integration|POST']['first_seen_at']);
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $table);
        }
    }
}
