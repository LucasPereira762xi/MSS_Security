<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\GraphQl\Catalog;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository as GraphQlPolicies;
use MSS\SecurityApiFirewall\Model\Learning\Recommendations;
use MSS\SecurityApiFirewall\Model\Learning\Report;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;
use PHPUnit\Framework\TestCase;

class LearningRecommendationsTest extends TestCase
{
    public function testFailedOnlyRouteIsNotObservedAndSuccessfulRouteGetsReviewableRateSuggestion(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $table = $db->quoteIdentifier($resource->getTableName('mss_api_firewall_endpoint'));
        $db->query('CREATE TEMPORARY TABLE ' . $table . ' (route_template VARCHAR(1024),
            http_method VARCHAR(16), status VARCHAR(16)) ENGINE=InnoDB');
        try {
            foreach (['/V1/failed', '/V1/live'] as $route) {
                $db->insert($resource->getTableName('mss_api_firewall_endpoint'), [
                    'route_template' => $route, 'http_method' => 'GET', 'status' => 'present']);
            }
            $report = $this->createMock(Report::class);
            $report->method('usage')->willReturn([
                'rest|/V1/failed|GET' => ['success' => 0, 'native_failure' => 30,
                    'guest_success' => 0, 'peak_hour' => 0, 'observed_hours' => 0],
                'rest|/V1/live|GET' => ['success' => 30, 'native_failure' => 0,
                    'guest_success' => 20, 'peak_hour' => 18, 'observed_hours' => 2,
                    'first_seen_at' => 3600, 'last_seen_at' => 7210,
                    'integration_ids' => [42]],
            ]);
            $catalog = $this->createMock(Catalog::class);
            $catalog->method('fields')->willReturn([]);
            $rates = $this->createMock(RuleRepository::class);
            $rates->method('snapshot')->willReturn([]);
            $graphql = $this->createMock(GraphQlPolicies::class);
            $graphql->method('snapshot')->willReturn([]);
            $suggestions = (new Recommendations($resource, $report, $catalog, $rates, $graphql))->forRun(5);
            $byKind = [];
            foreach ($suggestions as $item) {
                $byKind[$item['route_template'] . '|' . $item['kind']] = $item;
            }
            self::assertSame('not_observed', $byKind['/V1/failed|not_observed']['kind']);
            self::assertFalse($byKind['/V1/failed|not_observed']['actionable']);
            self::assertSame(20, $byKind['/V1/live|review_guest']['guest_success']);
            self::assertSame(['max_requests' => 28, 'window_seconds' => 3600],
                $byKind['/V1/live|hourly_rate']['proposed']);
            self::assertTrue($byKind['/V1/live|hourly_rate']['actionable']);
            self::assertSame(3600, $byKind['/V1/live|hourly_rate']['first_seen_at']);
            self::assertSame([42], $byKind['/V1/live|hourly_rate']['integration_ids']);
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $table);
        }
    }
}
