<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\Exception\InputException;
use Magento\Framework\Webapi\Rest\Request;
use Magento\Store\Model\StoreManagerInterface;
use Magento\Webapi\Controller\PathProcessor;
use Magento\Webapi\Controller\Rest\Router;
use PHPUnit\Framework\TestCase;

class RouteIdentityTest extends TestCase
{
    public function testStorePrefixAndPathParametersResolveSamePolicy(): void
    {
        $objectManager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $stores = $objectManager->get(StoreManagerInterface::class)->getStores(false, true);
        $storeCode = (string) array_key_first($stores);
        self::assertNotSame('', $storeCode);
        $pathProcessor = $objectManager->get(PathProcessor::class);
        $router = $objectManager->get(Router::class);
        $paths = ['/rest/V1/guest-carts/abc/items', '/rest/' . $storeCode . '/V1/guest-carts/xyz/items'];
        $templates = [];
        foreach ($paths as $path) {
            $normalized = $pathProcessor->process($path);
            $request = $this->createMock(Request::class);
            $request->method('getPathInfo')->willReturn($normalized);
            $request->method('getHttpMethod')->willReturn('GET');
            $templates[] = '/' . ltrim($router->match($request)->getRoutePath(), '/');
        }
        self::assertSame(['/V1/guest-carts/:cartId/items', '/V1/guest-carts/:cartId/items'], $templates);
    }

    public function testMethodOverrideHeaderCannotBypassPolicyIdentity(): void
    {
        $objectManager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $request = $objectManager->create(Request::class);
        $request->setPathInfo('/V1/guest-carts');
        $request->setMethod('POST');
        $request->getHeaders()->addHeaderLine('X-HTTP-Method-Override', 'GET');
        self::assertSame('POST', $request->getHttpMethod());
        $route = $objectManager->get(Router::class)->match($request);
        self::assertSame('POST', $request->getHttpMethod());
        self::assertSame('V1/guest-carts', $route->getRoutePath());
    }

    public function testUnregisteredMethodRetainsNativeFailure(): void
    {
        $objectManager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $request = $objectManager->create(Request::class);
        $request->setPathInfo('/V1/guest-carts');
        $request->setMethod('PATCH');
        $this->expectException(InputException::class);
        $objectManager->get(Router::class)->match($request);
    }

    public function testPutAndDeleteUseTheirDeclaredRouteTemplates(): void
    {
        $objectManager = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $router = $objectManager->get(Router::class);
        foreach ([
            ['PUT', '/V1/guest-carts/abc/collect-totals', 'V1/guest-carts/:cartId/collect-totals'],
            ['DELETE', '/V1/guest-carts/abc/coupons', 'V1/guest-carts/:cartId/coupons'],
        ] as [$method, $path, $template]) {
            $request = $objectManager->create(Request::class);
            $request->setPathInfo($path);
            $request->setMethod($method);
            self::assertSame($method, $request->getHttpMethod());
            self::assertSame($template, $router->match($request)->getRoutePath());
        }
    }
}
