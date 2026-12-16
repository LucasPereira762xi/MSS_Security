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

class PolicyRepositoryTest extends TestCase
{
    public function testGuestExceptionRequiresPresentAnonymousRouteAndInvalidatesSnapshot(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $catalog = $resource->getTableName('mss_api_firewall_endpoint');
        $table = $resource->getTableName('mss_api_firewall_guest_exception');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($catalog) . ' (
            route_template TEXT NOT NULL, http_method VARCHAR(16) NOT NULL,
            access_type VARCHAR(16) NOT NULL, status VARCHAR(16) NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($table) . ' (
            exception_key VARCHAR(64) NOT NULL PRIMARY KEY, route_template TEXT NOT NULL,
            http_method VARCHAR(16) NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        try {
            $template = '/V1/guest-carts/:cartId/shipping-information';
            $db->insert($catalog, ['route_template' => $template, 'http_method' => 'POST',
                'access_type' => 'anonymous', 'status' => 'present']);
            $db->insert($catalog, ['route_template' => '/V1/carts/mine', 'http_method' => 'GET',
                'access_type' => 'self', 'status' => 'present']);
            $data = [];
            $cache = $this->createMock(CacheInterface::class);
            $cache->method('load')->willReturnCallback(static function (string $key) use (&$data) {
                return $data[$key] ?? false;
            });
            $cache->method('save')->willReturnCallback(static function (string $value, string $key) use (&$data) {
                $data[$key] = $value;
                return true;
            });
            $cache->method('remove')->willReturnCallback(static function (string $key) use (&$data) {
                unset($data[$key]);
                return true;
            });
            $repo = new Repository($resource, $cache,
                $this->createMock(RecordPublisherInterface::class), new NullLogger());
            self::assertSame([], $repo->guestExceptionSnapshot());
            self::assertTrue($repo->setGuestException($template, 'POST', true));
            self::assertSame([$template . '|POST' => true], $repo->guestExceptionSnapshot());
            self::assertFalse($repo->setGuestException($template, 'POST', true));
            self::assertTrue($repo->setGuestException($template, '*', true));
            self::assertArrayHasKey($template . '|*', $repo->guestExceptionSnapshot());
            foreach ([['/V1/carts/mine', 'GET'], [$template, 'PUT']] as [$path, $method]) {
                try {
                    $repo->setGuestException($path, $method, true);
                    self::fail('Invalid exception was accepted');
                } catch (\InvalidArgumentException $exception) {
                    self::assertSame('Anonymous route is not present in catalog', $exception->getMessage());
                }
            }
            self::assertTrue($repo->setGuestException($template, 'POST', false));
            self::assertTrue($repo->setGuestException($template, '*', false));
            self::assertSame([], $repo->guestExceptionSnapshot());
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($table));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($catalog));
        }
    }

    public function testMethodPolicyChangeInvalidatesSnapshotAndInheritRemovesRule(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $catalog = $resource->getTableName('mss_api_firewall_endpoint');
        $methodTable = $resource->getTableName('mss_api_firewall_method_policy');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($catalog) . ' (
            route_template TEXT NOT NULL, http_method VARCHAR(16) NOT NULL, status VARCHAR(16) NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($methodTable) . ' (
            entity_id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            method_key VARCHAR(64) NOT NULL UNIQUE, route_template TEXT NOT NULL,
            http_method VARCHAR(16) NOT NULL, policy_state VARCHAR(8) NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        try {
            $db->insert($catalog, ['route_template' => '/V1/test/:id', 'http_method' => 'GET', 'status' => 'present']);
            $db->insert($catalog, ['route_template' => '/V1/test/:id', 'http_method' => 'POST', 'status' => 'present']);
            $cacheData = [];
            $cache = $this->createMock(CacheInterface::class);
            $cache->method('load')->willReturnCallback(static function (string $key) use (&$cacheData) {
                return $cacheData[$key] ?? false;
            });
            $cache->method('save')->willReturnCallback(static function (string $value, string $key) use (&$cacheData) {
                $cacheData[$key] = $value;
                return true;
            });
            $cache->method('remove')->willReturnCallback(static function (string $key) use (&$cacheData) {
                unset($cacheData[$key]);
                return true;
            });
            $events = $this->createMock(RecordPublisherInterface::class);
            $events->expects(self::exactly(3))->method('publishEvent')->willReturnCallback(
                static function (string $source, string $type, string $description, string $severity, array $context): ?int {
                    self::assertSame('MSS_SecurityApiFirewall', $source);
                    self::assertSame('api.method.policy_changed', $type);
                    self::assertSame('POST', $context['request_method']);
                    self::assertContains($context['metadata']['state'], ['deny', 'allow', 'inherit']);
                    return null;
                });
            $repo = new Repository($resource, $cache, $events, new NullLogger());
            self::assertSame([], $repo->methodSnapshot());
            self::assertTrue($repo->setMethodPolicy('/V1/test/:id', 'POST', 'deny'));
            self::assertSame(['/V1/test/:id|POST' => 'deny'], $repo->methodSnapshot());
            self::assertFalse($repo->setMethodPolicy('/V1/test/:id', 'POST', 'deny'));
            self::assertTrue($repo->setMethodPolicy('/V1/test/:id', 'POST', 'allow'));
            self::assertSame(['/V1/test/:id|POST' => 'allow'], $repo->methodSnapshot());
            try {
                $repo->setMethodPolicy('/V1/test/:id', 'PUT', 'deny');
                self::fail('Unregistered method was accepted');
            } catch (\InvalidArgumentException $exception) {
                self::assertSame('Method is not present in catalog', $exception->getMessage());
            }
            $db->update($catalog, ['status' => 'stale'], ['http_method = ?' => 'POST']);
            try {
                $repo->setMethodPolicy('/V1/test/:id', 'POST', 'deny');
                self::fail('Stale method was editable');
            } catch (\InvalidArgumentException $exception) {
                self::assertSame('Method is not present in catalog', $exception->getMessage());
            }
            self::assertSame(['/V1/test/:id|POST' => 'allow'], $repo->methodSnapshot());
            $db->update($catalog, ['status' => 'present'], ['http_method = ?' => 'POST']);
            self::assertTrue($repo->setMethodPolicy('/V1/test/:id', 'POST', 'inherit'));
            self::assertSame([], $repo->methodSnapshot());
            self::assertSame(0, (int) $db->fetchOne($db->select()->from($methodTable, ['COUNT(*)'])));
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($methodTable));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($catalog));
        }
    }

    public function testPolicyChangeInvalidatesSnapshot(): void
    {
        $resource = Bootstrap::create(BP, $_SERVER)->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $catalog = $resource->getTableName('mss_api_firewall_endpoint');
        $policy = $resource->getTableName('mss_api_firewall_endpoint_policy');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($catalog) . ' (
            entity_id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            route_template TEXT NOT NULL, status VARCHAR(16) NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($policy) . ' (
            entity_id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            template_key VARCHAR(64) NOT NULL UNIQUE, route_template TEXT NOT NULL,
            is_enabled SMALLINT UNSIGNED NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        try {
            $db->insert($catalog, ['route_template' => '/V1/test/:id', 'status' => 'present']);
            $cacheData = [];
            $cache = $this->createMock(CacheInterface::class);
            $cache->method('load')->willReturnCallback(static function (string $key) use (&$cacheData) {
                return $cacheData[$key] ?? false;
            });
            $cache->method('save')->willReturnCallback(static function (string $value, string $key) use (&$cacheData) {
                $cacheData[$key] = $value;
                return true;
            });
            $cache->expects(self::exactly(2))->method('remove')->willReturnCallback(
                static function (string $key) use (&$cacheData) { unset($cacheData[$key]); return true; });
            $repository = new Repository($resource, $cache, $this->createMock(RecordPublisherInterface::class), new NullLogger());

            self::assertSame([], $repository->snapshot());
            try {
                $repository->setEndpointEnabled('/V1/TEST/:id', false);
                self::fail('Case-changed template was accepted');
            } catch (\InvalidArgumentException $exception) {
                self::assertSame('Route template is not present in catalog', $exception->getMessage());
            }
            self::assertTrue($repository->setEndpointEnabled('/V1/test/:id', false));
            self::assertSame(['/V1/test/:id' => false], $repository->snapshot());
            self::assertFalse($repository->setEndpointEnabled('/V1/test/:id', false));
            self::assertTrue($repository->setEndpointEnabled('/V1/test/:id', true));
            self::assertSame(['/V1/test/:id' => true], $repository->snapshot());
            self::assertSame(1, (int) $db->fetchOne($db->select()->from($policy, ['COUNT(*)'])));

            $brokenCache = $this->createMock(CacheInterface::class);
            $brokenCache->method('remove')->willThrowException(new \RuntimeException('cache down'));
            $audit = $this->createMock(RecordPublisherInterface::class);
            $audit->expects(self::once())->method('publishEvent');
            $brokenRepository = new Repository($resource, $brokenCache, $audit, new NullLogger());
            try {
                $brokenRepository->setEndpointEnabled('/V1/test/:id', false);
                self::fail('Cache invalidation failure was not reported');
            } catch (\RuntimeException $exception) {
                self::assertSame('Policy saved, but cache invalidation failed', $exception->getMessage());
            }
            self::assertSame('0', (string) $db->fetchOne($db->select()->from($policy, ['is_enabled'])));
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($policy));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($catalog));
        }
    }
}
