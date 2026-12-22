<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class IpPolicyRepositoryTest extends TestCase
{
    public function testEmptyActiveListRejectedAndChangesInvalidateSnapshot(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $table = $resource->getTableName('mss_api_firewall_ip_policy');
        $catalog = $resource->getTableName('mss_api_firewall_endpoint');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($table) . ' (
            policy_key VARCHAR(64) NOT NULL PRIMARY KEY, scope VARCHAR(16) NOT NULL,
            route_template TEXT NULL, http_method VARCHAR(16) NULL,
            network_list TEXT NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($catalog) . ' (
            route_template TEXT NOT NULL, http_method VARCHAR(16) NOT NULL, status VARCHAR(16) NOT NULL
        ) ENGINE=InnoDB');
        try {
            $db->insert($catalog, ['route_template' => '/V1/test', 'http_method' => 'GET', 'status' => 'present']);
            $cacheData = [];
            $cache = $this->createMock(CacheInterface::class);
            $cache->method('load')->willReturnCallback(static function ($key) use (&$cacheData) { return $cacheData[$key] ?? false; });
            $cache->method('save')->willReturnCallback(static function ($value, $key) use (&$cacheData) {
                $cacheData[$key] = $value; return true;
            });
            $cache->method('remove')->willReturnCallback(static function ($key) use (&$cacheData) {
                unset($cacheData[$key]); return true;
            });
            $repo = new Repository($resource, $cache,
                $this->createMock(RecordPublisherInterface::class), new NullLogger());
            self::assertSame([], $repo->ipSnapshot());
            foreach (['global', 'endpoint', 'method'] as $scope) {
                try {
                    $repo->setIpPolicy($scope, $scope === 'global' ? null : '/V1/test',
                        $scope === 'method' ? 'GET' : null, 'allowlist', '');
                    self::fail('Empty active list accepted');
                } catch (\InvalidArgumentException $expected) {
                    self::assertNotSame('', $expected->getMessage());
                }
            }
            self::assertTrue($repo->setIpPolicy('global', null, null, 'allowlist', '192.0.2.5/24'));
            self::assertTrue($repo->setIpPolicy('endpoint', '/V1/test', null, 'allowlist', '192.0.2.64/26'));
            self::assertTrue($repo->setIpPolicy('method', '/V1/test', 'GET', 'allowlist', '192.0.2.65'));
            self::assertEqualsCanonicalizing([
                'global' => ['192.0.2.0/24'],
                '/V1/test|*' => ['192.0.2.64/26'],
                '/V1/test|GET' => ['192.0.2.65'],
            ], $repo->ipSnapshot());
            self::assertTrue($repo->setIpPolicy('method', '/V1/test', 'GET', 'any', ''));
            self::assertArrayNotHasKey('/V1/test|GET', $repo->ipSnapshot());

            $brokenCache = $this->createMock(CacheInterface::class);
            $brokenCache->method('remove')->willThrowException(new \RuntimeException('cache down'));
            $audit = $this->createMock(RecordPublisherInterface::class);
            $audit->expects(self::once())->method('publishEvent');
            $brokenRepo = new Repository($resource, $brokenCache, $audit, new NullLogger());
            try {
                $brokenRepo->setIpPolicy('global', null, null, 'any', '');
                self::fail('Cache invalidation failure was hidden');
            } catch (\RuntimeException $expected) {
                self::assertSame('IP policy saved, but cache invalidation failed', $expected->getMessage());
            }
            self::assertSame(0, (int) $db->fetchOne($db->select()->from($table, ['COUNT(*)'])
                ->where('scope = ?', 'global')));
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($catalog));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($table));
        }
    }
}
