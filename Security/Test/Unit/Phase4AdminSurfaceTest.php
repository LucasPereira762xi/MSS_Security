<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Backend\Model\View\Result\Forward;
use Magento\Backend\Model\View\Result\ForwardFactory;
use MSS\Security\Model\Settings;
use MSS\Security\Controller\Adminhtml\Events\Index as EventsIndex;
use MSS\Security\Controller\Adminhtml\Notifications\Index as NotificationsIndex;
use MSS\Security\Controller\Adminhtml\Notifications\Read;
use MSS\Security\Controller\Adminhtml\Overview\Index as OverviewIndex;
use PHPUnit\Framework\TestCase;

class Phase4AdminSurfaceTest extends TestCase
{
    public function testRoutesUseSeparateAclAndReadActionRequiresPost(): void
    {
        self::assertSame('MSS_Security::overview', OverviewIndex::ADMIN_RESOURCE);
        self::assertSame('MSS_Security::events', EventsIndex::ADMIN_RESOURCE);
        self::assertSame('MSS_Security::notifications', NotificationsIndex::ADMIN_RESOURCE);
        self::assertSame('MSS_Security::notifications', Read::ADMIN_RESOURCE);
        self::assertTrue(is_subclass_of(OverviewIndex::class, HttpGetActionInterface::class));
        self::assertTrue(is_subclass_of(EventsIndex::class, HttpGetActionInterface::class));
        self::assertTrue(is_subclass_of(NotificationsIndex::class, HttpGetActionInterface::class));
        self::assertTrue(is_subclass_of(Read::class, HttpPostActionInterface::class));
    }

    public function testOverviewMenuDependsOnGlobalFlag(): void
    {
        $xml = new \DOMDocument();
        self::assertTrue($xml->load(__DIR__ . '/../../etc/adminhtml/menu.xml'));
        $xpath = new \DOMXPath($xml);
        self::assertSame('mss_security/general/overview_enabled',
            $xpath->evaluate('string(/config/menu/add[@id="MSS_Security::overview_menu"]/@dependsOnConfig)'));
    }

    public function testDisabledOverviewForwardsDirectAccessToNoRoute(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isOverviewEnabled')->willReturn(false);
        $forward = $this->createMock(Forward::class);
        $forward->expects(self::once())->method('forward')->with('noroute')->willReturnSelf();
        $factory = $this->createMock(ForwardFactory::class);
        $factory->method('create')->willReturn($forward);
        $controller = (new \ReflectionClass(OverviewIndex::class))->newInstanceWithoutConstructor();
        foreach (['settings' => $settings, 'forwardFactory' => $factory] as $name => $value) {
            $property = new \ReflectionProperty(OverviewIndex::class, $name);
            $property->setAccessible(true);
            $property->setValue($controller, $value);
        }
        self::assertSame($forward, $controller->execute());
    }
}
