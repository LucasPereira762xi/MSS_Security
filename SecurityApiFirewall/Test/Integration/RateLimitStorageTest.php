<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\RateLimit\Counter;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class RateLimitStorageTest extends TestCase
{
    public function testRuleValidationSnapshotAndPurgeWithRealDatabase(): void
    {
        $om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $resource = $om->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $catalog = $resource->getTableName('mss_api_firewall_endpoint');
        $policy = $resource->getTableName('mss_api_firewall_rate_policy');
        $bucket = $resource->getTableName('mss_api_firewall_rate_bucket');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($catalog) . ' (
            route_template TEXT NOT NULL, http_method VARCHAR(16) NOT NULL, status VARCHAR(16) NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($policy) . ' (
            policy_key VARCHAR(64) NOT NULL PRIMARY KEY, scope VARCHAR(16) NOT NULL,
            route_template TEXT NULL, http_method VARCHAR(16) NULL,
            max_requests INT UNSIGNED NOT NULL, window_seconds INT UNSIGNED NOT NULL,
            updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($bucket) . ' (
            bucket_key VARCHAR(64) NOT NULL PRIMARY KEY, window_start INT UNSIGNED NOT NULL,
            reset_at INT UNSIGNED NOT NULL, request_count INT UNSIGNED NOT NULL,
            KEY (reset_at)
        ) ENGINE=InnoDB');
        try {
            $db->insert($catalog, ['route_template' => '/V1/test', 'http_method' => 'GET', 'status' => 'present']);
            $stored = [];
            $cache = $this->createMock(CacheInterface::class);
            $cache->method('load')->willReturnCallback(static function ($key) use (&$stored) {
                return $stored[$key] ?? false;
            });
            $cache->method('save')->willReturnCallback(static function ($value, $key) use (&$stored) {
                $stored[$key] = $value; return true;
            });
            $cache->method('remove')->willReturnCallback(static function ($key) use (&$stored) {
                unset($stored[$key]); return true;
            });
            $publisher = $this->createMock(RecordPublisherInterface::class);
            $repository = new RuleRepository($resource, $cache, $publisher, new NullLogger());
            self::assertSame([], $repository->snapshot());
            foreach ([[0, 60], [3, 0], [100001, 60], [3, 86401]] as [$max, $window]) {
                try {
                    $repository->setRule('global', null, null, $max, $window);
                    self::fail('Invalid rate limit accepted');
                } catch (\InvalidArgumentException $expected) {
                    self::assertNotSame('', $expected->getMessage());
                }
            }
            self::assertTrue($repository->setRule('global', null, null, 3, 60));
            self::assertSame(['global' => ['max_requests' => 3, 'window_seconds' => 60]],
                json_decode($stored['mss_api_firewall_rate_policy_last_good_v1'], true));
            self::assertTrue($repository->setRule('method', '/V1/test', 'GET', 1, 60));
            self::assertFalse($repository->setRule('method', '/V1/test', 'GET', 1, 60));
            self::assertEquals([
                'global' => ['max_requests' => 3, 'window_seconds' => 60],
                '/V1/test|GET' => ['max_requests' => 1, 'window_seconds' => 60],
            ], $repository->snapshot());
            $counter = new Counter($resource);
            self::assertSame(1, $counter->increment(str_repeat('a', 64), 120, 180));
            self::assertSame(2, $counter->increment(str_repeat('a', 64), 120, 180));
            $db->update($bucket, ['request_count' => 100001], ['bucket_key = ?' => str_repeat('a', 64)]);
            self::assertSame(100001, $counter->increment(str_repeat('a', 64), 120, 180));
            self::assertSame(0, $counter->purgeExpired(180));
            self::assertSame(1, $counter->purgeExpired(181));
            self::assertTrue($repository->setRule('global', null, null, null, null));
            self::assertSame(['/V1/test|GET' => ['max_requests' => 1, 'window_seconds' => 60]],
                $repository->snapshot());
            self::assertSame(['/V1/test|GET' => ['max_requests' => 1, 'window_seconds' => 60]],
                json_decode($stored['mss_api_firewall_rate_policy_last_good_v1'], true));
        } finally {
            foreach ([$bucket, $policy, $catalog] as $table) {
                $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($table));
            }
        }
    }
}
