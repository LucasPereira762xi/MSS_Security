<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

class CatalogDiff
{
    private const FIELDS = ['route_template', 'http_method', 'service_class', 'service_method',
        'acl_resources', 'access_type', 'is_secure'];

    public function changes(array $existing, array $discovered): array
    {
        $byKey = array_column($existing, null, 'route_key');
        $changes = [];
        foreach ($discovered as $row) {
            $old = $byKey[$row['route_key']] ?? null;
            if ($old === null || $old['status'] !== 'present' || $this->different($old, $row)) {
                $changes[] = $row;
            }
        }
        return $changes;
    }

    public function staleKeys(array $existing, array $discovered): array
    {
        $keys = array_fill_keys(array_column($discovered, 'route_key'), true);
        $stale = [];
        foreach ($existing as $row) {
            if ($row['status'] === 'present' && !isset($keys[$row['route_key']])) {
                $stale[] = $row['route_key'];
            }
        }
        return $stale;
    }

    private function different(array $old, array $row): bool
    {
        foreach (self::FIELDS as $field) {
            if ((string) $old[$field] !== (string) $row[$field]) {
                return true;
            }
        }
        return false;
    }
}
