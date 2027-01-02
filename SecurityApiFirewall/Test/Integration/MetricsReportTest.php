<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\Metrics\Recorder;
use MSS\SecurityApiFirewall\Model\Metrics\Report;
use MSS\SecurityApiFirewall\Ui\DataProvider\MetricsListing;
use PHPUnit\Framework\TestCase;

class MetricsReportTest extends TestCase
{
    public function testUiListingLoadsRealAggregatesAndPeriodFilter(): void
    {
        self::assertTrue(class_exists(MetricsListing::class));
        $manager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $resource = $manager->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $table = $db->quoteIdentifier($resource->getTableName('mss_api_firewall_metric_hour'));
        $db->query('CREATE TEMPORARY TABLE ' . $table . ' (
            metric_key VARCHAR(64) NOT NULL PRIMARY KEY, hour_start INT UNSIGNED NOT NULL,
            route_template VARCHAR(1024) NOT NULL, protocol VARCHAR(16) NOT NULL, http_method VARCHAR(16) NOT NULL,
            actor_type VARCHAR(16) NOT NULL, result_type VARCHAR(20) NOT NULL,
            request_count BIGINT UNSIGNED NOT NULL, latency_total_ms BIGINT UNSIGNED NOT NULL,
            latency_samples BIGINT UNSIGNED NOT NULL, last_seen_at INT UNSIGNED NOT NULL,
            KEY (hour_start)
        ) ENGINE=InnoDB');
        try {
            (new Recorder($resource))->record('/V1/real/:id', 'GET', 'guest', 'allowed', 17, time());
            (new Recorder($resource))->record('/V1/older', 'GET', 'guest', 'allowed', 10, time() - 8 * 86400);
            $provider = $manager->create(MetricsListing::class, [
                'name' => 'mss_api_firewall_metrics_listing_data_source',
                'primaryFieldName' => 'metric_key', 'requestFieldName' => 'id'
            ]);
            $data = $provider->getData();
            self::assertSame(1, $data['totalRecords']);
            self::assertSame('/V1/real/:id', $data['items'][0]['route_template']);
            self::assertSame(1, $data['summary']['total']);
            $longPeriod = $manager->create(MetricsListing::class, [
                'name' => 'mss_api_firewall_metrics_listing_data_source',
                'primaryFieldName' => 'metric_key', 'requestFieldName' => 'id'
            ]);
            $filter = $manager->create(\Magento\Framework\Api\FilterBuilder::class)
                ->setField('period')->setValue(720)->setConditionType('eq')->create();
            $longPeriod->addFilter($filter);
            $longPeriod->setLimit(2, 1);
            $longData = $longPeriod->getData();
            self::assertSame(2, $longData['totalRecords']);
            self::assertSame(2, $longData['summary']['total']);
            self::assertSame('/V1/real/:id', $longData['items'][0]['route_template']);
            (new Recorder($resource))->record('/graphql/Query.products', 'POST', 'guest', 'mss_blocked',
                4, time(), 'graphql');
            $graphql = $manager->create(MetricsListing::class, [
                'name' => 'mss_api_firewall_metrics_listing_data_source',
                'primaryFieldName' => 'metric_key', 'requestFieldName' => 'id'
            ]);
            $graphql->addFilter($manager->create(\Magento\Framework\Api\FilterBuilder::class)
                ->setField('protocol')->setValue('graphql')->setConditionType('eq')->create());
            $graphqlData = $graphql->getData();
            self::assertSame(1, $graphqlData['totalRecords']);
            self::assertSame('graphql', $graphqlData['items'][0]['protocol']);
            self::assertSame(1, $graphqlData['summary']['total']);
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $table);
        }
    }

    public function testTotalsTopEndpointsAndPaginationUseRealAggregates(): void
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
            $recorder->record('/V1/a', 'GET', 'guest', 'allowed', 10, 7200);
            $recorder->record('/V1/a', 'GET', 'guest', 'allowed', 20, 7201);
            $recorder->record('/V1/a', 'GET', 'guest', 'mss_blocked', 5, 7202);
            $recorder->record('/V1/b', 'POST', 'integration', 'would_block', 7, 7203);
            $report = new Report($resource);
            $summary = $report->summary(24, 8000);
            self::assertSame(4, $summary['total']);
            self::assertSame(1, $summary['mss_blocked']);
            self::assertSame(1, $summary['would_block']);
            self::assertSame(3, $summary['guest']);
            self::assertSame(1, $summary['integration']);
            self::assertSame(10.5, $summary['average_ms']);
            self::assertSame(2, $report->endpointCount(24, 8000));
            self::assertSame('/V1/a', $report->topEndpoints(24, 8000, 1, 1)[0]['route_template']);
            self::assertSame('/V1/b', $report->topEndpoints(24, 8000, 2, 1)[0]['route_template']);
            self::assertSame(0, $report->summary(24, 8000 + 2 * 86400)['total']);
            $recorder->record('/graphql/Query.products', 'POST', 'guest', 'mss_blocked', 2, 7204, 'graphql');
            self::assertSame(1, $report->summary(24, 8000, 'graphql')['total']);
            self::assertSame(4, $report->summary(24, 8000, 'rest')['total']);
            self::assertSame('graphql', $report->topEndpoints(24, 8000, 1, 20, 'graphql')[0]['protocol']);
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($table));
        }
    }
}
