<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\AuthorizationInterface;
use MSS\Security\Block\Adminhtml\Notifications;
use PHPUnit\Framework\TestCase;

class NotificationActionTest extends TestCase
{
    public function testActionLinkRequiresAclAndFutureExpiry(): void
    {
        $authorization = $this->createMock(AuthorizationInterface::class);
        $authorization->method('isAllowed')->willReturn(false);
        $block = $this->getMockBuilder(Notifications::class)->disableOriginalConstructor()->onlyMethods(['getAuthorization', 'getUrl'])->getMock();
        $block->method('getAuthorization')->willReturn($authorization);
        $block->expects(self::never())->method('getUrl');
        $row = ['action_label' => 'Investigate', 'action_route' => 'mss_security/events/index',
            'action_resource' => 'MSS_Security::events', 'action_params' => '{}', 'expires_at' => null];
        self::assertNull($block->actionUrl($row));
        $row['expires_at'] = '2000-01-01 00:00:00';
        self::assertNull($block->actionUrl($row));
    }
    public function testAllowedActionUsesInternalRouteAndParameters(): void
    {
        $authorization = $this->createMock(AuthorizationInterface::class);
        $authorization->method('isAllowed')->with('MSS_Security::events')->willReturn(true);
        $block = $this->getMockBuilder(Notifications::class)->disableOriginalConstructor()->onlyMethods(['getAuthorization', 'getUrl'])->getMock();
        $block->method('getAuthorization')->willReturn($authorization);
        $block->expects(self::once())->method('getUrl')->with('mss_security/events/index', ['page' => 2])->willReturn('/admin/events/key/current');
        self::assertSame('/admin/events/key/current', $block->actionUrl([
            'action_label' => 'Investigate', 'action_route' => 'mss_security/events/index',
            'action_resource' => 'MSS_Security::events', 'action_params' => '{"page":2}', 'expires_at' => null,
        ]));
    }
    public function testStoredBuilderDirectiveIsNeverRenderedAsLink(): void
    {
        $authorization = $this->createMock(AuthorizationInterface::class);
        $authorization->method('isAllowed')->willReturn(true);
        $block = $this->getMockBuilder(Notifications::class)->disableOriginalConstructor()->onlyMethods(['getAuthorization', 'getUrl'])->getMock();
        $block->method('getAuthorization')->willReturn($authorization);
        $block->expects(self::never())->method('getUrl');
        self::assertNull($block->actionUrl([
            'action_label' => 'Investigate', 'action_route' => 'mss_security/events/index',
            'action_resource' => 'MSS_Security::events', 'action_params' => '{"_query":"redirect=https://evil.test"}', 'expires_at' => null,
        ]));
    }
}
