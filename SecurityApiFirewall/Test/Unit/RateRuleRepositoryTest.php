<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Psr\Log\LoggerInterface;

class RateRuleRepositoryTest extends TestCase
{
    public function testFreshWorkerUsesSharedLastGoodPolicyDuringDatabaseOutage(): void
    {
        $snapshot = ['global' => ['max_requests' => 3, 'window_seconds' => 60]];
        $resource = $this->createMock(ResourceConnection::class);
        $resource->method('getConnection')->willThrowException(new \RuntimeException('database unavailable'));
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturnCallback(static function (string $key) use ($snapshot) {
            return $key === 'mss_api_firewall_rate_policy_last_good_v1' ? json_encode($snapshot) : false;
        });
        $repository = new RuleRepository($resource, $cache,
            $this->createMock(RecordPublisherInterface::class), new NullLogger());

        self::assertSame($snapshot, $repository->snapshot());
    }

    public function testCacheAndLoggerFailureDoNotInterruptFailOpen(): void
    {
        $resource = $this->createMock(ResourceConnection::class);
        $resource->method('getConnection')->willThrowException(new \RuntimeException('database unavailable'));
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willThrowException(new \RuntimeException('cache unavailable'));
        $logger = $this->createMock(LoggerInterface::class);
        $logger->method('warning')->willThrowException(new \RuntimeException('logger unavailable'));
        $repository = new RuleRepository($resource, $cache,
            $this->createMock(RecordPublisherInterface::class), $logger);

        self::assertSame([], $repository->snapshot());
    }
}
