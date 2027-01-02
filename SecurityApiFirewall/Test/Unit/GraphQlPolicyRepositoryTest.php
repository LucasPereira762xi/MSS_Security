<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository;
use PHPUnit\Framework\TestCase;

class GraphQlPolicyRepositoryTest extends TestCase
{
    public function testRejectsClientSuppliedOperationLabelsAsPolicyKeys(): void
    {
        self::assertTrue(PolicyRepository::validField('Query.products'));
        self::assertFalse(PolicyRepository::validField('MyOperation'));
        self::assertFalse(PolicyRepository::validField('Query.products?secret=1'));
    }

    public function testRejectsInvalidRateAndIpBeforeAnyDatabaseWrite(): void
    {
        $resource = $this->createMock(ResourceConnection::class);
        $resource->expects(self::never())->method('getConnection');
        $repository = new PolicyRepository($resource, $this->createMock(CacheInterface::class));
        $input = ['is_enabled' => '1', 'deny_guest' => '0', 'integration_only' => '0',
            'integration_mode' => 'any', 'networks' => 'not-an-ip', 'max_requests' => '0',
            'window_seconds' => '0'];
        $this->expectException(\InvalidArgumentException::class);
        $repository->save('Query.products', $input);
    }
}
