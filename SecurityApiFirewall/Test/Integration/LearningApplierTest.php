<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\CacheInterface;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository as GraphQlPolicies;
use MSS\SecurityApiFirewall\Model\Learning\Applier;
use MSS\SecurityApiFirewall\Model\Learning\Recommendations;
use MSS\SecurityApiFirewall\Model\Learning\Session;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;
use PHPUnit\Framework\TestCase;

class LearningApplierTest extends TestCase
{
    public function testGraphQlRateApplicationPreservesUnrelatedPolicyAndRestoresPreviousRate(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $app = $resource->getTableName('mss_api_firewall_learning_application');
        $policy = $resource->getTableName('mss_api_firewall_graphql_policy');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($app) . ' (
            application_id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, run_id INT UNSIGNED NOT NULL,
            suggestion_id VARCHAR(64) NOT NULL UNIQUE, protocol VARCHAR(16) NOT NULL,
            route_template VARCHAR(1024) NOT NULL, http_method VARCHAR(16) NOT NULL,
            status VARCHAR(16) NOT NULL, previous_json TEXT NOT NULL, proposed_json TEXT NOT NULL,
            applied_at INT UNSIGNED NOT NULL, reverted_at INT UNSIGNED NULL,
            applied_by INT UNSIGNED NOT NULL, reverted_by INT UNSIGNED NULL) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($policy) . ' (
            field_key VARCHAR(64) PRIMARY KEY, field_name VARCHAR(255) NOT NULL UNIQUE,
            is_enabled SMALLINT NOT NULL, deny_guest SMALLINT NOT NULL, network_list TEXT NOT NULL,
            integration_mode VARCHAR(16) NOT NULL, integration_ids TEXT NOT NULL,
            integration_only SMALLINT NOT NULL, max_requests INT NOT NULL,
            window_seconds INT NOT NULL, updated_at DATETIME NOT NULL) ENGINE=InnoDB');
        try {
            $field = 'Query.products';
            $db->insert($policy, ['field_key' => hash('sha256', $field), 'field_name' => $field,
                'is_enabled' => 1, 'deny_guest' => 1, 'network_list' => '[]',
                'integration_mode' => 'any', 'integration_ids' => '[]', 'integration_only' => 0,
                'max_requests' => 0, 'window_seconds' => 0, 'updated_at' => gmdate('Y-m-d H:i:s')]);
            $item = ['id' => str_repeat('b', 64), 'protocol' => 'graphql',
                'route_template' => '/graphql/' . $field, 'http_method' => '*',
                'kind' => 'hourly_rate', 'actionable' => true, 'current' => null,
                'proposed' => ['max_requests' => 60, 'window_seconds' => 3600]];
            $session = $this->createMock(Session::class);
            $session->method('run')->willReturn(['status' => 'ended']);
            $recommendations = $this->createMock(Recommendations::class);
            $recommendations->method('forRun')->willReturn([$item]);
            $repository = new GraphQlPolicies($resource, $this->createMock(CacheInterface::class));
            $applier = new Applier($resource, $session, $recommendations,
                $this->createMock(RuleRepository::class), $repository,
                $this->createMock(RecordPublisherInterface::class));
            self::assertTrue($applier->apply(2, $item['id'], hash('sha256', 'null'), 9));
            $row = $db->fetchRow('SELECT * FROM ' . $db->quoteIdentifier($policy));
            self::assertSame(1, (int) $row['deny_guest']);
            self::assertSame(60, (int) $row['max_requests']);
            $db->update($policy, ['integration_only' => 1]);
            $id = (int) $db->fetchOne('SELECT application_id FROM ' . $db->quoteIdentifier($app));
            self::assertTrue($applier->revert($id, 9));
            $row = $db->fetchRow('SELECT * FROM ' . $db->quoteIdentifier($policy));
            self::assertSame(1, (int) $row['deny_guest']);
            self::assertSame(1, (int) $row['integration_only']);
            self::assertSame(0, (int) $row['max_requests']);
        } finally {
            foreach ([$policy, $app] as $table) {
                $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($table));
            }
        }
    }

    public function testExplicitRestApplicationAndReversalRejectStalePolicy(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $app = $resource->getTableName('mss_api_firewall_learning_application');
        $rate = $resource->getTableName('mss_api_firewall_rate_policy');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($app) . ' (
            application_id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, run_id INT UNSIGNED NOT NULL,
            suggestion_id VARCHAR(64) NOT NULL UNIQUE, protocol VARCHAR(16) NOT NULL,
            route_template VARCHAR(1024) NOT NULL, http_method VARCHAR(16) NOT NULL,
            status VARCHAR(16) NOT NULL, previous_json TEXT NOT NULL, proposed_json TEXT NOT NULL,
            applied_at INT UNSIGNED NOT NULL, reverted_at INT UNSIGNED NULL,
            applied_by INT UNSIGNED NOT NULL, reverted_by INT UNSIGNED NULL) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($rate) . ' (
            policy_key VARCHAR(64) PRIMARY KEY, max_requests INT NOT NULL,
            window_seconds INT NOT NULL) ENGINE=InnoDB');
        try {
            $suggestion = ['id' => str_repeat('a', 64), 'protocol' => 'rest',
                'route_template' => '/V1/test', 'http_method' => 'GET',
                'kind' => 'hourly_rate', 'actionable' => true,
                'current' => null, 'proposed' => ['max_requests' => 40, 'window_seconds' => 3600]];
            $session = $this->createMock(Session::class);
            $session->method('run')->willReturn(['status' => 'ended']);
            $recommendations = $this->createMock(Recommendations::class);
            $currentSuggestion = $suggestion;
            $recommendations->method('forRun')->willReturnCallback(
                static function () use (&$currentSuggestion): array { return [$currentSuggestion]; });
            $rates = $this->createMock(RuleRepository::class);
            $rates->method('setRule')->willReturnCallback(static function ($scope, $route, $method,
                $max, $window) use ($db, $rate): bool {
                $lockName = 'mssaf' . substr(hash('sha256', 'rest|' . $route . '|' . $method), 0, 58);
                self::assertNotFalse($db->fetchOne('SELECT IS_USED_LOCK(?)', [$lockName]));
                $key = hash('sha256', $route . '|' . $method);
                $db->delete($rate, ['policy_key = ?' => $key]);
                if ($max !== null) {
                    $db->insert($rate, ['policy_key' => $key, 'max_requests' => $max,
                        'window_seconds' => $window]);
                }
                return true;
            });
            $applier = new Applier($resource, $session, $recommendations, $rates,
                $this->createMock(GraphQlPolicies::class),
                $this->createMock(RecordPublisherInterface::class));
            self::assertTrue($applier->apply(1, $suggestion['id'], hash('sha256', 'null'), 9));
            $lockName = 'mssaf' . substr(hash('sha256', 'rest|/V1/test|GET'), 0, 58);
            self::assertNull($db->fetchOne('SELECT IS_USED_LOCK(?)', [$lockName]));
            self::assertSame(40, (int) $db->fetchOne('SELECT max_requests FROM ' . $db->quoteIdentifier($rate)));
            self::assertFalse($applier->apply(1, $suggestion['id'], hash('sha256', 'null'), 9));
            $currentSuggestion['id'] = str_repeat('c', 64);
            $currentSuggestion['current'] = ['max_requests' => 40, 'window_seconds' => 3600];
            try {
                $applier->apply(2, $currentSuggestion['id'], Applier::currentHash($currentSuggestion['current']), 9);
                self::fail('Overlapping rate suggestion was accepted');
            } catch (\LogicException $expected) {
                self::assertSame('Another learning suggestion already controls this rate rule',
                    $expected->getMessage());
            }
            $id = (int) $db->fetchOne('SELECT application_id FROM ' . $db->quoteIdentifier($app));
            $db->update($rate, ['max_requests' => 50]);
            self::assertFalse($applier->revert($id, 9));
            $db->update($rate, ['max_requests' => 40]);
            self::assertTrue($applier->revert($id, 9));
            self::assertSame(0, (int) $db->fetchOne('SELECT COUNT(*) FROM ' . $db->quoteIdentifier($rate)));
        } finally {
            foreach ([$rate, $app] as $table) {
                $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($table));
            }
        }
    }
}
