<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

class CatalogFilters
{
    public function parse(array $input): array
    {
        $page = filter_var($input['page'] ?? null, FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => 1000000]]);
        $path = $input['path'] ?? '';
        $method = $input['method'] ?? '';
        $access = $input['access'] ?? '';
        $status = $input['status'] ?? '';
        return [
            'page' => $page ?: 1,
            'path' => is_string($path) ? mb_substr(trim($path), 0, 255) : '',
            'method' => is_string($method) && in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], true) ? $method : '',
            'access' => is_string($access) && in_array($access, ['anonymous', 'self', 'restricted'], true) ? $access : '',
            'status' => is_string($status) && in_array($status, ['present', 'stale'], true) ? $status : '',
        ];
    }
}
