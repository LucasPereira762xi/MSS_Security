<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\Metrics\Recorder;
use PHPUnit\Framework\TestCase;

class MetricsStorageTest extends TestCase
{
    public function testAggregateExcludesSensitiveDataAndPurgesExpiredHours(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $table = $resource->getTableName('mss_api_firewall_metric_hour');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($table) . ' (
            metric_key VARCHAR(64) NOT NULL PRIMARY KEY, hour_start INT UNSIGNED NOT NULL,
            route_template VARCHAR(1024) NOT NULL, protocol VARCHAR(16) NOT NULL, http_method VARCHAR(16) NOT NULL,
            actor_type VARCHAR(16) NOT NULL, result_type VARCHAR(20) NOT NULL,
            request_count BIGINT UNSIGNED NOT NULL, latency_total_ms BIGINT UNSIGNED NOT NULL,
            latency_samples BIGINT UNSIGNED NOT NULL, last_seen_at INT UNSIGNED NOT NULL,
            KEY (hour_start)
        ) ENGINE=InnoDB');
        try {
            $recorder = new Recorder($resource);
            $recorder->record('/V1/test/:id', 'GET', 'customer', 'allowed', 12, 7200);
            $recorder->record('/V1/test/:id', 'GET', 'customer', 'allowed', 8, 7201);
            $recorder->record('/V1/private?token=secret', 'GET', 'guest', 'native_failure', 3, 7202);
            $recorder->record('/graphql/Query.products', 'POST', 'guest', 'mss_blocked', 4, 7203, 'graphql');
            $rows = $db->fetchAll($db->select()->from($table)->order('route_template DESC'));
            self::assertCount(3, $rows);
            self::assertSame('_unknown', $rows[0]['route_template']);
            $byTemplate = array_column($rows, null, 'route_template');
            self::assertSame('graphql', $byTemplate['/graphql/Query.products']['protocol']);
            self::assertSame('2', (string) $byTemplate['/V1/test/:id']['request_count']);
            self::assertSame('20', (string) $byTemplate['/V1/test/:id']['latency_total_ms']);
            self::assertStringNotContainsString('secret', json_encode($rows));
            self::assertSame(0, $recorder->purge(7200));
            self::assertSame(3, $recorder->purge(10800));
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($table));
        }
    }
}
