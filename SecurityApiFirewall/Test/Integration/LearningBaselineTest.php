<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\Learning\Recorder;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use PHPUnit\Framework\TestCase;

class LearningBaselineTest extends TestCase
{
    public function testAggregatesOutcomesAndOnlyStoresSuccessfulIntegrationId(): void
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
            $recorder = new Recorder($resource);
            $context = new RequestContext('rest', '/V1/products/:sku', 'GET', false, false,
                null, null, UserContextInterface::USER_TYPE_INTEGRATION, 42);
            $recorder->record(1, $context, 'native_failure', 7200);
            $recorder->record(1, $context, 'native_success', 7201);
            $recorder->record(1, $context, 'native_success', 7202);
            $rows = $db->fetchAll('SELECT outcome, integration_id, request_count, first_seen_at, last_seen_at
                FROM ' . $table . ' ORDER BY outcome');
            self::assertCount(2, $rows);
            self::assertSame(0, (int) $rows[0]['integration_id']);
            self::assertSame(1, (int) $rows[0]['request_count']);
            self::assertSame(42, (int) $rows[1]['integration_id']);
            self::assertSame(2, (int) $rows[1]['request_count']);
            self::assertSame(7201, (int) $rows[1]['first_seen_at']);
            self::assertSame(7202, (int) $rows[1]['last_seen_at']);
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $table);
        }
    }
}
