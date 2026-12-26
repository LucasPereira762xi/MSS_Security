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
        self::assertCount(11, $items[0]['actions']);
        foreach (array_diff_key($items[0]['actions'], array_flip([
            'ip_endpoint', 'ip_method', 'integration_endpoint', 'integration_method',
            'rate_endpoint', 'rate_method'])) as $action) {
            self::assertTrue($action['post']);
            self::assertArrayHasKey('confirm', $action);
        }
        self::assertStringContainsString('ip_scope=endpoint', $items[0]['actions']['ip_endpoint']['href']);
        self::assertStringContainsString('ip_scope=method', $items[0]['actions']['ip_method']['href']);
        self::assertStringContainsString('/mss_api_firewall/ip/edit?', $items[0]['actions']['ip_endpoint']['href']);
        self::assertStringContainsString('/mss_api_firewall/ip/edit?', $items[0]['actions']['ip_method']['href']);
        self::assertArrayNotHasKey('post', $items[0]['actions']['ip_method']);
        self::assertStringContainsString('/mss_api_firewall/integration/edit?',
            $items[0]['actions']['integration_endpoint']['href']);
        self::assertStringContainsString('integration_scope=method',
            $items[0]['actions']['integration_method']['href']);
        self::assertStringContainsString('rate_scope=endpoint', $items[0]['actions']['rate_endpoint']['href']);
        self::assertStringContainsString('rate_scope=method', $items[0]['actions']['rate_method']['href']);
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

    public function testIpPolicyColumnShowsApplicableLists(): void
    {
        $policies = $this->createMock(Repository::class);
        $policies->method('ipSnapshot')->willReturn([
            'global' => ['192.0.2.0/24'], '/V1/test|GET' => ['192.0.2.8'],
        ]);
        $column = new PolicyState($this->createMock(ContextInterface::class),
            $this->createMock(UiComponentFactory::class), $policies, [], ['name' => 'ip_policy']);
        $source = ['data' => ['items' => [['route_template' => '/V1/test', 'http_method' => 'GET',
            'access_type' => 'restricted']]]];
        self::assertSame('Global + Method', $column->prepareDataSource($source)['data']['items'][0]['ip_policy']);
    }
}
