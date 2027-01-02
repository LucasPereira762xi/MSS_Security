<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\History\Recorder;
use MSS\SecurityApiFirewall\Model\History\Report;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Ui\DataProvider\HistoryListing;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class BlockedHistoryTest extends TestCase
{
    public function testDeniedRequestIsRecordedOnceWithReasonAndNullParentEventId(): void
    {
        $this->withTables(function ($db, string $history, string $hour, Recorder $recorder, ResourceConnection $resource): void {
            $context = new RequestContext('rest', '/V1/carts/:cartId', 'GET');
            $recorder->record($context, new Decision(false, 'endpoint_disabled', 403), null);
            $rows = $db->fetchAll($db->select()->from($history));
            self::assertCount(1, $rows);
            self::assertSame('endpoint_disabled', $rows[0]['reason']);
            self::assertSame('/V1/carts/:cartId', $rows[0]['route_template']);
            self::assertNull($rows[0]['parent_event_id']);
            self::assertMatchesRegularExpression('/^[a-f0-9]{32}$/', $rows[0]['correlation_id']);
            self::assertSame('1', (string) $db->fetchOne($db->select()->from($hour, ['recorded_count'])));
        });
    }

    public function testGraphQlBlockStoresOnlyNormalizedFieldAndProtocol(): void
    {
        $this->withTables(function ($db, string $history, string $hour, Recorder $recorder): void {
            $recorder->record(new RequestContext('graphql', '/graphql/Query.products', 'POST', false,
                true, '192.0.2.4', 'secret=not-stored'), new Decision(false, 'graphql_field_disabled', 403), null);
            $row = $db->fetchRow($db->select()->from($history));
            self::assertSame('graphql', $row['protocol']);
            self::assertSame('/graphql/Query.products', $row['route_template']);
            self::assertSame('graphql_field_disabled', $row['reason']);
            self::assertStringNotContainsString('secret', json_encode($row));
        });
    }

    public function testHistoryVolumeCapReportsDroppedDetails(): void
    {
        $this->withTables(function ($db, string $history, string $hour, Recorder $recorder,
            ResourceConnection $resource, $manager, RecordPublisherInterface $publisher): void {
            $publisher->expects(self::once())->method('publishEvent')->with(
                'MSS_SecurityApiFirewall', 'api.attack.threshold_reached');
            $context = new RequestContext('rest', '/V1/test', 'GET');
            for ($i = 0; $i < 4; $i++) {
                $recorder->record($context, new Decision(false, 'method_disabled', 403), null);
            }
            self::assertSame('2', (string) $db->fetchOne($db->select()->from($history, ['COUNT(*)'])));
            $counts = $db->fetchRow($db->select()->from($hour));
            self::assertSame('2', (string) $counts['recorded_count']);
            self::assertSame('2', (string) $counts['dropped_count']);
            $summary = (new Report($resource))->summary(24, 1735689600);
            self::assertSame(['recorded' => 2, 'dropped' => 2], $summary);
        });
    }

    public function testAllowedAndObservedRequestsNotInBlockedHistory(): void
    {
        $this->withTables(function ($db, string $history, string $hour, Recorder $recorder, ResourceConnection $resource): void {
            $recorder->record(new RequestContext('rest', '/V1/test', 'GET'),
                new Decision(true, 'no_mss_veto', 0), null);
            self::assertSame('0', (string) $db->fetchOne($db->select()->from($history, ['COUNT(*)'])));
            self::assertSame('0', (string) $db->fetchOne($db->select()->from($hour, ['COUNT(*)'])));
        });
    }

    public function testRetentionAndSecretsAreExcluded(): void
    {
        $this->withTables(function ($db, string $history, string $hour, Recorder $recorder, ResourceConnection $resource): void {
            $recorder->record(new RequestContext('rest', '/V1/private?token=secret', 'GET', false,
                false, '192.0.2.4', 'Bearer secret'), new Decision(false, 'endpoint_disabled', 403), 17);
            $row = $db->fetchRow($db->select()->from($history));
            self::assertSame('_unknown', $row['route_template']);
            self::assertStringNotContainsString('secret', json_encode($row));
            self::assertSame('17', (string) $row['parent_event_id']);
            self::assertSame(1, $recorder->purge('2026-01-01 00:00:00'));
            self::assertSame('0', (string) $db->fetchOne($db->select()->from($history, ['COUNT(*)'])));
        });
    }

    public function testRetentionKeepsCurrentPartialHourAccounting(): void
    {
        $this->withTables(function ($db, string $history, string $hour, Recorder $recorder): void {
            $recorder->record(new RequestContext('rest', '/V1/test', 'GET'),
                new Decision(false, 'guest_denied', 403), null);
            $recorder->purge('2025-01-01 00:30:00');
            self::assertSame('1', (string) $db->fetchOne($db->select()->from($hour, ['COUNT(*)'])));
        });
    }

    public function testHistoryListingUsesRealRowsAndReportsDroppedDetails(): void
    {
        $this->withTables(function ($db, string $history, string $hour, Recorder $recorder,
            ResourceConnection $resource, $manager): void {
            $context = new RequestContext('rest', '/V1/test', 'GET');
            for ($i = 0; $i < 3; $i++) {
                $recorder->record($context, new Decision(false, 'endpoint_disabled', 403), null);
            }
            $state = $manager->get(State::class);
            try {
                $state->setAreaCode('adminhtml');
            } catch (\Magento\Framework\Exception\LocalizedException $ignored) {
            }
            $manager->create(\Magento\Framework\App\Area::class, ['areaCode' => 'adminhtml'])
                ->load(\Magento\Framework\App\Area::PART_CONFIG);
            $clock = $this->createMock(Clock::class);
            $clock->method('now')->willReturn(1735689600);
            $provider = $manager->create(HistoryListing::class, [
                'name' => 'mss_api_firewall_history_listing_data_source',
                'primaryFieldName' => 'entity_id', 'requestFieldName' => 'id', 'clock' => $clock
            ]);
            $data = $provider->getData();
            self::assertSame(2, $data['totalRecords']);
            self::assertSame('/V1/test', $data['items'][0]['route_template']);
            self::assertSame(1, $data['history_summary']['dropped']);
            $paged = $manager->create(HistoryListing::class, [
                'name' => 'mss_api_firewall_history_listing_data_source',
                'primaryFieldName' => 'entity_id', 'requestFieldName' => 'id', 'clock' => $clock
            ]);
            $paged->setLimit(1, 1);
            self::assertCount(1, $paged->getData()['items']);
            $filtered = $manager->create(HistoryListing::class, [
                'name' => 'mss_api_firewall_history_listing_data_source',
                'primaryFieldName' => 'entity_id', 'requestFieldName' => 'id', 'clock' => $clock
            ]);
            $filter = $manager->create(\Magento\Framework\Api\FilterBuilder::class)
                ->setField('reason')->setValue('guest_denied')->setConditionType('eq')->create();
            $filtered->addFilter($filter);
            self::assertSame(0, $filtered->getData()['totalRecords']);
        });
    }

    private function withTables(callable $assert): void
    {
        $manager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $resource = $manager->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $history = $resource->getTableName('mss_api_firewall_blocked_request');
        $hour = $resource->getTableName('mss_api_firewall_blocked_hour');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($history) . ' (
            entity_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, created_at DATETIME NOT NULL,
            protocol VARCHAR(16) NOT NULL, route_template VARCHAR(1024) NOT NULL,
            http_method VARCHAR(16) NOT NULL, store_id SMALLINT UNSIGNED NULL,
            actor_type VARCHAR(16) NOT NULL, actor_id INT UNSIGNED NULL,
            ip_address VARCHAR(45) NULL, reason VARCHAR(40) NOT NULL,
            rule_key VARCHAR(64) NOT NULL, http_status SMALLINT UNSIGNED NOT NULL,
            correlation_id VARCHAR(32) NOT NULL, parent_event_id INT UNSIGNED NULL,
            UNIQUE KEY (correlation_id), KEY (created_at)
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($hour) . ' (
            hour_start INT UNSIGNED NOT NULL PRIMARY KEY, recorded_count INT UNSIGNED NOT NULL,
            dropped_count BIGINT UNSIGNED NOT NULL
        ) ENGINE=InnoDB');
        try {
            $settings = $this->createMock(Settings::class);
            $settings->method('historyLimitPerHour')->willReturn(2);
            $clock = $this->createMock(Clock::class);
            $clock->method('now')->willReturn(1735689600);
            $publisher = $this->createMock(RecordPublisherInterface::class);
            $recorder = new Recorder($resource, $settings, $clock,
                $publisher, $this->createMock(CacheInterface::class),
                new NullLogger());
            $assert($db, $history, $hour, $recorder, $resource, $manager, $publisher);
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($hour));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($history));
        }
    }
}
