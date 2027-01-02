<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\GraphQl\Inspector;
use PHPUnit\Framework\TestCase;

class GraphQlInspectorTest extends TestCase
{
    public function testRootFieldsUseSchemaNamesAcrossAliasesAndFragments(): void
    {
        $result = (new Inspector())->inspect('query Shop { first: products(search:"x") { items { sku } } ...More }'
            . ' fragment More on Query { second: customer { email } }');
        self::assertSame(['Query.products', 'Query.customer'], $result['fields']);
        self::assertSame(3, $result['depth']);
    }

    public function testMutationRootAndIntrospectionAreRecognized(): void
    {
        $result = (new Inspector())->inspect('mutation { setGuestEmailOnCart(input:{cart_id:"x",email:"a"}) { cart { id } } }');
        self::assertSame(['Mutation.setGuestEmailOnCart'], $result['fields']);
        self::assertFalse($result['introspection']);
        self::assertTrue((new Inspector())->inspect('{ __schema { queryType { name } } }')['introspection']);
        self::assertSame([], (new Inspector())->inspect('{ __typename }')['fields']);
    }

    public function testMultipleOperationsAreRejectedBecauseInstalledControllerDoesNotPassOperationName(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new Inspector())->inspect('query One { products(search:"x") { items { sku } } } query Two { __typename }');
    }

    public function testFragmentCycleAndExpansionBudgetAreRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new Inspector())->inspect('{ ...A } fragment A on Query { ...B } fragment B on Query { ...A }');
    }

    public function testRepeatedFragmentExpansionCountsTowardComplexity(): void
    {
        $result = (new Inspector())->inspect('{ ...A ...A } fragment A on Query { products(search:"x") { items { sku } } }');
        self::assertSame(['Query.products'], $result['fields']);
        self::assertSame(6, $result['nodes']);
        $this->expectException(\InvalidArgumentException::class);
        (new Inspector())->inspect('{ ...A ...A } fragment A on Query { products(search:"x") { items { sku } } }', 5);
    }
}
