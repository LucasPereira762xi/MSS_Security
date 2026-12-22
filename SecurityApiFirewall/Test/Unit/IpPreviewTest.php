<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\Policy\Repository;
use PHPUnit\Framework\TestCase;

class IpPreviewTest extends TestCase
{
    public function testPreviewChecksGlobalAndLocalRulesWithoutChangingThem(): void
    {
        $repository = $this->getMockBuilder(Repository::class)->disableOriginalConstructor()
            ->onlyMethods(['ipSnapshot'])->getMock();
        $repository->method('ipSnapshot')->willReturn([
            'global' => ['192.0.2.0/24'], '/V1/test|*' => ['192.0.2.0/25'],
            '/V1/test|GET' => ['192.0.2.64/26'],
        ]);
        self::assertTrue($repository->testIp('192.0.2.70', '/V1/test', 'GET'));
        self::assertFalse($repository->testIp('192.0.2.5', '/V1/test', 'GET'));
        self::assertTrue($repository->testIp('192.0.2.5'));
        self::assertFalse($repository->testIp('198.51.100.1'));
        $this->expectException(\InvalidArgumentException::class);
        $repository->testIp('192.0.2.0/24');
    }
}
