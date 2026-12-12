<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\CatalogDiff;
use PHPUnit\Framework\TestCase;

class CatalogDiffTest extends TestCase
{
    public function testRefreshIsIdempotent(): void
    {
        $route = ['route_key' => str_repeat('a', 64), 'route_template' => '/V1/test', 'http_method' => 'GET',
            'service_class' => 'A', 'service_method' => 'read', 'acl_resources' => '["anonymous"]',
            'access_type' => 'anonymous', 'is_secure' => 0];
        $diff = new CatalogDiff();
        self::assertSame([$route], $diff->changes([], [$route]));
        self::assertSame([], $diff->changes([$route + ['entity_id' => 7, 'status' => 'present']], [$route]));
    }

    public function testRemovedRouteIsMarkedStale(): void
    {
        $existing = ['route_key' => str_repeat('b', 64), 'route_template' => '/V1/gone', 'http_method' => 'POST',
            'service_class' => 'A', 'service_method' => 'save', 'acl_resources' => '["self"]',
            'access_type' => 'self', 'is_secure' => 1, 'entity_id' => 9, 'status' => 'present'];
        $diff = new CatalogDiff();
        self::assertSame([str_repeat('b', 64)], $diff->staleKeys([$existing], []));
        self::assertSame([], $diff->staleKeys([array_merge($existing, ['status' => 'stale'])], []));
    }
}
