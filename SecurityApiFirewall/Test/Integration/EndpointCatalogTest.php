<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use Magento\Webapi\Model\Config\Converter;
use Magento\Webapi\Model\ConfigInterface;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\CatalogDiff;
use MSS\SecurityApiFirewall\Model\EndpointCatalog;
use MSS\SecurityApiFirewall\Model\RestEndpointDiscovery;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class EndpointCatalogTest extends TestCase
{
    public function testRefreshPreservesIdsAndMarksRemovedRoutesStale(): void
    {
        $objectManager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $resource = $objectManager->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $endpoint = $resource->getTableName('mss_api_firewall_endpoint');
        $state = $resource->getTableName('mss_api_firewall_catalog_state');
        $methodPolicy = $resource->getTableName('mss_api_firewall_method_policy');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($endpoint) . ' (
            entity_id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            route_key VARCHAR(64) NOT NULL UNIQUE, route_template TEXT NOT NULL,
            http_method VARCHAR(16) NOT NULL, service_class VARCHAR(255) NOT NULL,
            service_method VARCHAR(128) NOT NULL, acl_resources TEXT NOT NULL,
            access_type VARCHAR(16) NOT NULL, is_secure SMALLINT UNSIGNED NOT NULL,
            status VARCHAR(16) NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($state) . ' (
            entity_id SMALLINT UNSIGNED NOT NULL PRIMARY KEY,
            refreshed_at DATETIME NOT NULL, discovered_count INT UNSIGNED NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($methodPolicy) . ' (
            method_key VARCHAR(64) NOT NULL PRIMARY KEY, route_template TEXT NOT NULL,
            http_method VARCHAR(16) NOT NULL, policy_state VARCHAR(8) NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        try {
            $route = static fn (string $method): array => [
                Converter::KEY_SERVICE => [Converter::KEY_SERVICE_CLASS => 'Fixture\\Api', Converter::KEY_SERVICE_METHOD => $method],
                Converter::KEY_ACL_RESOURCES => ['anonymous' => true], Converter::KEY_SECURE => false,
                Converter::KEY_DATA_PARAMETERS => [], Converter::KEY_INPUT_ARRAY_SIZE_LIMIT => null,
            ];
            $config = $this->createMock(ConfigInterface::class);
            $config->method('getServices')->willReturnOnConsecutiveCalls(
                [Converter::KEY_ROUTES => ['/V1/fixture' => ['GET' => $route('read'), 'POST' => $route('write')]]],
                [Converter::KEY_ROUTES => ['/V1/fixture' => ['GET' => $route('read'), 'POST' => $route('write')]]],
                [Converter::KEY_ROUTES => ['/V1/fixture' => ['GET' => $route('read')]]]
            );
            $publisher = $this->createMock(RecordPublisherInterface::class);
            $publisher->expects(self::exactly(2))->method('publishEvent');
            $catalog = new EndpointCatalog($resource, new RestEndpointDiscovery($config),
                new CatalogDiff(), $publisher, new NullLogger());

            self::assertSame(['discovered' => 2, 'changed' => 2, 'stale' => 0], $catalog->refresh());
            $db->insert($methodPolicy, ['method_key' => hash('sha256', '/V1/fixture|POST'),
                'route_template' => '/V1/fixture', 'http_method' => 'POST',
                'policy_state' => 'deny', 'updated_at' => gmdate('Y-m-d H:i:s')]);
            $listing = $catalog->listing(['page' => 1, 'path' => '/V1/fixture', 'method' => 'POST',
                'access' => 'anonymous', 'status' => 'present']);
            self::assertSame(1, $listing['total']);
            self::assertSame('POST', $listing['items'][0]['http_method']);
            self::assertNotNull($listing['last_updated']);
            $first = $db->fetchPairs($db->select()->from($endpoint, ['route_key', 'entity_id']));
            self::assertSame(['discovered' => 2, 'changed' => 0, 'stale' => 0], $catalog->refresh());
            self::assertSame($first, $db->fetchPairs($db->select()->from($endpoint, ['route_key', 'entity_id'])));
            self::assertSame(['discovered' => 1, 'changed' => 0, 'stale' => 1], $catalog->refresh());
            self::assertSame('stale', $db->fetchOne($db->select()->from($endpoint, ['status'])->where('http_method = ?', 'POST')));
            self::assertSame('deny', $db->fetchOne($db->select()->from($methodPolicy, ['policy_state'])
                ->where('http_method = ?', 'POST')));
            self::assertSame(2, (int) $db->fetchOne($db->select()->from($endpoint, ['COUNT(*)'])));
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($methodPolicy));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($state));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($endpoint));
        }
    }
}
