<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use MSS\Security\Block\Adminhtml\Notifications;
use MSS\Security\Ui\Column\NotificationActions;
use PHPUnit\Framework\TestCase;

class NotificationGridActionsTest extends TestCase
{
    public function testUnreadNotificationUsesNativePostAction(): void
    {
        $block = $this->createMock(Notifications::class);
        $block->method('actionUrl')->willReturn('/safe/action');
        $url = $this->createMock(UrlInterface::class);
        $url->method('getUrl')->willReturn('/admin/mark-read/id/7');
        $column = new NotificationActions($this->createMock(ContextInterface::class),
            $this->createMock(UiComponentFactory::class), $block, $url, [], ['name' => 'actions']);
        $source = ['data' => ['items' => [['entity_id' => 7, 'is_read' => 0, 'action_label' => 'View']]]];
        $actions = $column->prepareDataSource($source)['data']['items'][0]['actions'];
        self::assertSame('/safe/action', $actions['open']['href']);
        self::assertTrue($actions['mark_read']['post']);
        self::assertSame('/admin/mark-read/id/7', $actions['mark_read']['href']);
    }
}
