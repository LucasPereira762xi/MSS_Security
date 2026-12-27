<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\CacheInterface;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\BlockEventPublisher;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class BlockEventPublisherTest extends TestCase
{
    public function testRepeatedDenialPublishesOneEventPerRouteAndMethod(): void
    {
        $values = [];
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturnCallback(static function (string $key) use (&$values) {
            return $values[$key] ?? false;
        });
        $cache->method('save')->willReturnCallback(static function (string $value, string $key) use (&$values) {
            $values[$key] = $value;
            return true;
        });
        $publisher = $this->createMock(RecordPublisherInterface::class);
        $publisher->expects(self::once())->method('publishEvent')->with(
            'MSS_SecurityApiFirewall', 'api.request.blocked', self::anything(), 'warning',
            ['request_path' => '/V1/guest-carts/:cartId', 'request_method' => 'GET',
                'metadata' => ['reason' => 'endpoint_disabled']]
        )->willReturn(17);
        $events = new BlockEventPublisher($cache, $publisher, new NullLogger());
        $context = new RequestContext('rest', '/V1/guest-carts/:cartId', 'GET');
        self::assertSame(17, $events->publish($context, 'endpoint_disabled'));
        self::assertNull($events->publish($context, 'endpoint_disabled'));
    }
}
