<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Webapi\Model\Config\Converter;
use Magento\Webapi\Model\ConfigInterface;
use MSS\SecurityApiFirewall\Model\RestEndpointDiscovery;
use PHPUnit\Framework\TestCase;

class RestEndpointDiscoveryTest extends TestCase
{
    public function testDiscoveryUsesMergedRoutes(): void
    {
        $rows = $this->discover([
            '/V1/custom/:id' => [
                'GET' => $this->route('Vendor\\Api\\FirstInterface', 'first', ['anonymous' => true]),
                'POST' => $this->route('Vendor\\Api\\OverrideInterface', 'save', ['Vendor_Module::save' => true], true),
            ],
        ]);

        self::assertCount(2, $rows);
        self::assertSame('Vendor\\Api\\OverrideInterface', $rows['/V1/custom/:id|POST']['service_class']);
        self::assertSame('save', $rows['/V1/custom/:id|POST']['service_method']);
        self::assertSame(1, $rows['/V1/custom/:id|POST']['is_secure']);
    }

    public function testDifferentMethodsHaveDifferentKeys(): void
    {
        $rows = $this->discover(['/V1/cart/:cartId' => [
            'GET' => $this->route('A', 'read', ['self' => true]),
            'DELETE' => $this->route('A', 'delete', ['self' => true]),
        ]]);
        self::assertArrayHasKey('/V1/cart/:cartId|GET', $rows);
        self::assertArrayHasKey('/V1/cart/:cartId|DELETE', $rows);
        self::assertNotSame($rows['/V1/cart/:cartId|GET']['route_key'], $rows['/V1/cart/:cartId|DELETE']['route_key']);
    }

    public function testAnonymousSelfAndRestrictedAreDistinct(): void
    {
        $rows = $this->discover([
            '/V1/public' => ['GET' => $this->route('A', 'one', ['anonymous' => true])],
            '/V1/me' => ['GET' => $this->route('A', 'two', ['self' => true])],
            '/V1/private' => ['GET' => $this->route('A', 'three', ['Vendor_Module::read' => true])],
        ]);
        self::assertSame('anonymous', $rows['/V1/public|GET']['access_type']);
        self::assertSame('self', $rows['/V1/me|GET']['access_type']);
        self::assertSame('restricted', $rows['/V1/private|GET']['access_type']);
    }

    private function discover(array $routes): array
    {
        $config = $this->createMock(ConfigInterface::class);
        $config->method('getServices')->willReturn([Converter::KEY_ROUTES => $routes]);
        return (new RestEndpointDiscovery($config))->discover();
    }

    private function route(string $class, string $method, array $resources, bool $secure = false): array
    {
        return [
            Converter::KEY_SERVICE => [Converter::KEY_SERVICE_CLASS => $class, Converter::KEY_SERVICE_METHOD => $method],
            Converter::KEY_ACL_RESOURCES => $resources,
            Converter::KEY_SECURE => $secure,
            Converter::KEY_DATA_PARAMETERS => [],
            Converter::KEY_INPUT_ARRAY_SIZE_LIMIT => null,
        ];
    }
}
