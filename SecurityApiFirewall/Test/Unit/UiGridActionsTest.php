<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\AuthorizationInterface;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Ui\Column\EndpointActions;
use MSS\SecurityApiFirewall\Ui\Column\PolicyState;
use PHPUnit\Framework\TestCase;

class UiGridActionsTest extends TestCase
{
    public function testNativeActionsArePostOnlyAndRespectManageAcl(): void
    {
        $policies = $this->createMock(Repository::class);
        $policies->method('snapshot')->willReturn([]);
        $policies->method('methodSnapshot')->willReturn([]);
        $policies->method('guestExceptionSnapshot')->willReturn([]);
        $url = $this->createMock(UrlInterface::class);
        $url->method('getUrl')->willReturnCallback(static function ($route, $params): string {
            return '/admin/' . $route . '?' . http_build_query($params);
        });
        $acl = $this->createMock(AuthorizationInterface::class);
        $acl->method('isAllowed')->willReturn(true);
        $column = new EndpointActions($this->createMock(ContextInterface::class),
            $this->createMock(UiComponentFactory::class), $policies, $acl, $url, [], ['name' => 'actions']);
        $source = ['data' => ['items' => [
            ['entity_id' => 1, 'route_template' => '/V1/guest-carts', 'http_method' => 'POST',
                'access_type' => 'anonymous', 'status' => 'present'],
            ['entity_id' => 2, 'route_template' => '/V1/old', 'http_method' => 'GET',
                'access_type' => 'anonymous', 'status' => 'stale'],
        ]]];
        $items = $column->prepareDataSource($source)['data']['items'];
        self::assertCount(5, $items[0]['actions']);
        foreach ($items[0]['actions'] as $action) {
            self::assertTrue($action['post']);
            self::assertArrayHasKey('confirm', $action);
        }
        self::assertSame([], $items[1]['actions']);

        $deniedAcl = $this->createMock(AuthorizationInterface::class);
        $deniedAcl->method('isAllowed')->willReturn(false);
        $denied = new EndpointActions($this->createMock(ContextInterface::class),
            $this->createMock(UiComponentFactory::class), $policies, $deniedAcl, $url, [], ['name' => 'actions']);
        self::assertSame($source, $denied->prepareDataSource($source));
    }

    public function testPolicyColumnsShowStoredState(): void
    {
        $policies = $this->createMock(Repository::class);
        $policies->method('snapshot')->willReturn(['/V1/guest-carts' => false]);
        $policies->method('methodSnapshot')->willReturn(['/V1/guest-carts|POST' => 'deny']);
        $policies->method('guestExceptionSnapshot')->willReturn(['/V1/guest-carts|POST' => true]);
        $source = ['data' => ['items' => [['route_template' => '/V1/guest-carts',
            'http_method' => 'POST', 'access_type' => 'anonymous']]]];
        foreach (['endpoint_policy' => 'Disabled', 'method_policy' => 'Deny',
            'guest_policy' => 'Method exception'] as $name => $expected) {
            $column = new PolicyState($this->createMock(ContextInterface::class),
                $this->createMock(UiComponentFactory::class), $policies, [], ['name' => $name]);
            self::assertSame($expected, $column->prepareDataSource($source)['data']['items'][0][$name]);
        }
    }
}
