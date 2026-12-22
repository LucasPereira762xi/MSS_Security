<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\Integration\Directory;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class IntegrationPolicyRepositoryTest extends TestCase
{
    public function testPolicyUsesActiveNativeIntegrationsAndInvalidatesSnapshot(): void
    {
        $om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $resource = $om->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $catalog = $resource->getTableName('mss_api_firewall_endpoint');
        $policy = $resource->getTableName('mss_api_firewall_integration_policy');
        $native = $resource->getTableName('integration');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($catalog) . ' (
            route_template TEXT NOT NULL, http_method VARCHAR(16) NOT NULL, status VARCHAR(16) NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($policy) . ' (
            policy_key VARCHAR(64) NOT NULL PRIMARY KEY, scope VARCHAR(16) NOT NULL,
            route_template TEXT NOT NULL, http_method VARCHAR(16) NULL,
            mode VARCHAR(16) NOT NULL, integration_ids TEXT NOT NULL,
            integration_only SMALLINT NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($native) . ' (
            integration_id INT UNSIGNED NOT NULL PRIMARY KEY, name VARCHAR(255) NOT NULL,
            status SMALLINT UNSIGNED NOT NULL
        ) ENGINE=InnoDB');
        try {
            $db->insert($catalog, ['route_template' => '/V1/test', 'http_method' => 'GET', 'status' => 'present']);
            $db->insert($native, ['integration_id' => 7, 'name' => 'ERP', 'status' => 1]);
            $db->insert($native, ['integration_id' => 8, 'name' => 'Inactive', 'status' => 0]);
            $stored = [];
            $cache = $this->createMock(CacheInterface::class);
            $cache->method('load')->willReturnCallback(static function ($key) use (&$stored) { return $stored[$key] ?? false; });
            $cache->method('save')->willReturnCallback(static function ($value, $key) use (&$stored) {
                $stored[$key] = $value; return true;
            });
            $cache->method('remove')->willReturnCallback(static function ($key) use (&$stored) {
                unset($stored[$key]); return true;
            });
            $publisher = $this->createMock(RecordPublisherInterface::class);
            $publisher->expects(self::exactly(2))->method('publishEvent')
                ->with('MSS_SecurityApiFirewall', 'api.integration.policy_changed', self::anything(),
                    'info', self::callback(static function (array $context): bool {
                        return !isset($context['token']) && !isset($context['secret']);
                    }));
            $directory = $om->create(Directory::class);
            self::assertSame('1', (string) $db->fetchOne($db->select()->from($native, ['status'])
                ->where('integration_id = ?', 7)));
            $repo = new Repository($resource, $cache, $publisher, new NullLogger(), $directory);
            self::assertSame([], $repo->integrationSnapshot());
            self::assertTrue($repo->isActiveIntegration(7));
            self::assertFalse($repo->isActiveIntegration(8));
            self::assertSame([['value' => 7, 'label' => '#7 ERP (Active)']], $directory->activeOptions());
            foreach ([[7, 8], [], [0], [7, 7], [[7]]] as $ids) {
                try {
                    $repo->setIntegrationPolicy('endpoint', '/V1/test', null, 'allowlist', $ids, false);
                    self::fail('Invalid integration IDs accepted');
                } catch (\InvalidArgumentException $expected) {
                    self::assertNotSame('', $expected->getMessage());
                }
            }
            self::assertTrue($repo->setIntegrationPolicy('endpoint', '/V1/test', null,
                'allowlist', [7], false, 3));
            self::assertSame(['/V1/test|*' => ['mode' => 'allowlist', 'ids' => [7],
                'integration_only' => false]], $repo->integrationSnapshot());
            self::assertFalse($repo->setIntegrationPolicy('endpoint', '/V1/test', null,
                'allowlist', [7], false, 3));
            $db->update($native, ['status' => 0], ['integration_id = ?' => 7]);
            self::assertFalse($repo->isActiveIntegration(7));
            self::assertTrue($repo->setIntegrationPolicy('endpoint', '/V1/test', null,
                'any', [], false, 3));
            self::assertSame([], $repo->integrationSnapshot());
        } finally {
            foreach ([$native, $policy, $catalog] as $table) {
                $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($table));
            }
        }
    }
}
