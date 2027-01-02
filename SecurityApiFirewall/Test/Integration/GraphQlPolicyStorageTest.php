<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository;
use PHPUnit\Framework\TestCase;

class GraphQlPolicyStorageTest extends TestCase
{
    public function testFieldPolicyIsValidatedSavedAndReadFromRealDatabase(): void
    {
        $manager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $resource = $manager->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $table = $db->quoteIdentifier($resource->getTableName('mss_api_firewall_graphql_policy'));
        $cache = $manager->get(CacheInterface::class);
        $cache->remove('mss_api_firewall_graphql_policy_v1');
        $db->query('CREATE TEMPORARY TABLE ' . $table . ' (
            field_key VARCHAR(64) NOT NULL PRIMARY KEY, field_name VARCHAR(255) NOT NULL UNIQUE,
            is_enabled SMALLINT NOT NULL, deny_guest SMALLINT NOT NULL, network_list TEXT NOT NULL,
            integration_mode VARCHAR(16) NOT NULL, integration_ids TEXT NOT NULL,
            integration_only SMALLINT NOT NULL, max_requests INT NOT NULL, window_seconds INT NOT NULL,
            updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        try {
            $repository = new PolicyRepository($resource, $cache);
            $repository->save('Query.products', ['is_enabled' => '0', 'deny_guest' => '1',
                'integration_only' => '0', 'integration_mode' => 'allowlist',
                'integration_ids' => '7, 9', 'networks' => '192.0.2.0/24',
                'max_requests' => '3', 'window_seconds' => '60']);
            $rule = $repository->snapshot()['Query.products'];
            self::assertFalse($rule['is_enabled']);
            self::assertSame(['192.0.2.0/24'], $rule['networks']);
            self::assertSame([7, 9], $rule['integration_ids']);
            self::assertSame(3, $rule['max_requests']);
            self::assertSame(1, (int) $db->fetchOne('SELECT COUNT(*) FROM ' . $table));
        } finally {
            $cache->remove('mss_api_firewall_graphql_policy_v1');
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $table);
        }
    }
}
