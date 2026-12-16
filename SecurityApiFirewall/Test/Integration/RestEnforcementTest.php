<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Exception\AuthorizationException;
use Magento\Framework\Webapi\Authorization;
use Magento\Framework\Webapi\Exception as WebapiException;
use Magento\Framework\Webapi\Rest\Request;
use Magento\Store\Model\StoreManagerInterface;
use Magento\Webapi\Controller\Rest\RequestValidator;
use Magento\Webapi\Controller\Rest\Router;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\BlockEventPublisher;
use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Plugin\Rest\Guard;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class RestEnforcementTest extends TestCase
{
    public function testMethodDenyAndEndpointPrecedenceBeforeService(): void
    {
        $objectManager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $resource = $objectManager->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $catalog = $resource->getTableName('mss_api_firewall_endpoint');
        $endpointPolicy = $resource->getTableName('mss_api_firewall_endpoint_policy');
        $methodPolicy = $resource->getTableName('mss_api_firewall_method_policy');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($catalog) . ' (
            route_template TEXT NOT NULL, http_method VARCHAR(16) NOT NULL, status VARCHAR(16) NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($endpointPolicy) . ' (
            template_key VARCHAR(64) NOT NULL PRIMARY KEY, route_template TEXT NOT NULL,
            is_enabled SMALLINT UNSIGNED NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        $db->query('CREATE TEMPORARY TABLE ' . $db->quoteIdentifier($methodPolicy) . ' (
            method_key VARCHAR(64) NOT NULL PRIMARY KEY, route_template TEXT NOT NULL,
            http_method VARCHAR(16) NOT NULL, policy_state VARCHAR(8) NOT NULL, updated_at DATETIME NOT NULL
        ) ENGINE=InnoDB');
        try {
            $template = '/V1/guest-carts/:cartId/items';
            foreach (['GET', 'POST'] as $method) {
                $db->insert($catalog, ['route_template' => $template, 'http_method' => $method, 'status' => 'present']);
            }
            $cacheData = [];
            $cache = $this->createMock(CacheInterface::class);
            $cache->method('load')->willReturnCallback(static function (string $key) use (&$cacheData) {
                return $cacheData[$key] ?? false;
            });
            $cache->method('save')->willReturnCallback(static function (string $value, string $key) use (&$cacheData) {
                $cacheData[$key] = $value;
                return true;
            });
            $cache->method('remove')->willReturnCallback(static function (string $key) use (&$cacheData) {
                unset($cacheData[$key]);
                return true;
            });
            $repository = new Repository($resource, $cache,
                $this->createMock(RecordPublisherInterface::class), new NullLogger());
            $settings = $this->createMock(Settings::class);
            $settings->method('isEnabled')->willReturn(true);
            $engine = new Engine($settings, $repository);
            $router = $objectManager->get(Router::class);
            $authorization = $this->createMock(Authorization::class);
            $authorization->method('isAllowed')->willReturn(true);
            $events = $this->createMock(BlockEventPublisher::class);

            $repository->setMethodPolicy($template, 'POST', 'deny');
            self::assertSame(1, $this->serviceCalls('GET', $router, $engine, $settings, $authorization, $events, $objectManager));
            $this->assertDenied('POST', $router, $engine, $settings, $authorization, $events, $objectManager,
                'Forbidden');

            $repository->setMethodPolicy($template, 'POST', 'inherit');
            self::assertSame(1, $this->serviceCalls('POST', $router, $engine, $settings, $authorization, $events, $objectManager));

            $nativeDenied = $this->createMock(Authorization::class);
            $nativeDenied->method('isAllowed')->willReturn(false);
            $request = $this->request('GET');
            $validator = new RequestValidator($request, $router,
                $objectManager->get(StoreManagerInterface::class), $nativeDenied);
            $guard = new Guard($settings, $engine, $router, $request, $events,
                $this->createMock(UserContextInterface::class));
            try {
                $guard->aroundValidate($validator, static function () use ($validator): void { $validator->validate(); });
                self::fail('Native ACL denial was bypassed');
            } catch (AuthorizationException $exception) {
                self::assertNotSame('', $exception->getMessage());
            }

            $repository->setEndpointEnabled($template, false);
            $repository->setMethodPolicy($template, 'POST', 'allow');
            $this->assertDenied('POST', $router, $engine, $settings, $authorization, $events, $objectManager,
                'Forbidden');

            $firewallOff = $this->createMock(Settings::class);
            $firewallOff->method('isEnabled')->willReturn(false);
            self::assertSame(1, $this->serviceCalls('POST', $router, new Engine($firewallOff, $repository),
                $firewallOff, $authorization, $events, $objectManager));
        } finally {
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($methodPolicy));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($endpointPolicy));
            $db->query('DROP TEMPORARY TABLE IF EXISTS ' . $db->quoteIdentifier($catalog));
        }
    }

    private function serviceCalls(string $method, Router $router, Engine $engine, Settings $settings,
        Authorization $authorization, BlockEventPublisher $events, $objectManager): int
    {
        $request = $this->request($method);
        $validator = new RequestValidator($request, $router,
            $objectManager->get(StoreManagerInterface::class), $authorization);
        $guard = new Guard($settings, $engine, $router, $request, $events,
            $this->createMock(UserContextInterface::class));
        $serviceCalls = 0;
        $guard->aroundValidate($validator, static function () use ($validator): void { $validator->validate(); });
        ++$serviceCalls;
        return $serviceCalls;
    }

    private function assertDenied(string $method, Router $router, Engine $engine, Settings $settings,
        Authorization $authorization, BlockEventPublisher $events, $objectManager, string $message): void
    {
        $request = $this->request($method);
        $validator = new RequestValidator($request, $router,
            $objectManager->get(StoreManagerInterface::class), $authorization);
        $guard = new Guard($settings, $engine, $router, $request, $events,
            $this->createMock(UserContextInterface::class));
        $serviceCalls = 0;
        try {
            $guard->aroundValidate($validator, static function () use ($validator): void { $validator->validate(); });
            ++$serviceCalls;
            self::fail('Denied request reached the service');
        } catch (WebapiException $exception) {
            self::assertSame(403, $exception->getHttpCode());
            self::assertSame($message, $exception->getMessage());
        }
        self::assertSame(0, $serviceCalls);
    }

    private function request(string $method): Request
    {
        $request = $this->createMock(Request::class);
        $request->method('getPathInfo')->willReturn('/V1/guest-carts/test-cart/items');
        $request->method('getHttpMethod')->willReturn($method);
        $request->method('isSecure')->willReturn(true);
        return $request;
    }
}
