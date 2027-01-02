<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\GraphQl\ConfigInterface;
use Magento\Framework\GraphQl\Config\Element\TypeInterface;
use MSS\SecurityApiFirewall\Model\GraphQl\Catalog;
use PHPUnit\Framework\TestCase;

class GraphQlCatalogTest extends TestCase
{
    public function testDiscoversRealRootFieldsFromStitchedSchemaConfig(): void
    {
        $config = $this->createMock(ConfigInterface::class);
        $query = $this->createMock(TypeInterface::class);
        $query->method('getFields')->willReturn(['products' => [], 'customer' => []]);
        $mutation = $this->createMock(TypeInterface::class);
        $mutation->method('getFields')->willReturn(['setCart' => []]);
        $config->method('getConfigElement')->willReturnCallback(
            fn (string $type) => $type === 'Query' ? $query : $mutation);
        self::assertSame(['Mutation.setCart', 'Query.customer', 'Query.products'],
            (new Catalog($config))->fields());
    }
}
