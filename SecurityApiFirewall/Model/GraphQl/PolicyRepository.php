<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\GraphQl;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\Ip\Networks;

class PolicyRepository
{
    private const TABLE = 'mss_api_firewall_graphql_policy';
    private const CACHE = 'mss_api_firewall_graphql_policy_v1';

    public function __construct(private ResourceConnection $resource, private CacheInterface $cache)
    {
    }

    public function snapshot(): array
    {
        $cached = $this->cache->load(self::CACHE);
        if (is_string($cached)) {
            $value = json_decode($cached, true);
            if (is_array($value)) {
                return $value;
            }
        }
        $rows = $this->resource->getConnection()->fetchAll(
            $this->resource->getConnection()->select()->from($this->resource->getTableName(self::TABLE)));
        $result = [];
        foreach ($rows as $row) {
            $name = (string) $row['field_name'];
            if (!self::validField($name)) {
                continue;
            }
            $result[$name] = [
                'is_enabled' => (bool) $row['is_enabled'],
                'deny_guest' => (bool) $row['deny_guest'],
                'networks' => json_decode((string) $row['network_list'], true) ?: [],
                'integration_mode' => (string) $row['integration_mode'],
                'integration_ids' => json_decode((string) $row['integration_ids'], true) ?: [],
                'integration_only' => (bool) $row['integration_only'],
                'max_requests' => (int) $row['max_requests'],
                'window_seconds' => (int) $row['window_seconds'],
            ];
        }
        $this->cache->save(json_encode($result), self::CACHE, [], 300);
        return $result;
    }

    public function save(string $field, array $input): void
    {
        if (!self::validField($field)) {
            throw new \InvalidArgumentException('Invalid GraphQL root field');
        }
        foreach (['is_enabled', 'deny_guest', 'integration_only'] as $flag) {
            if (!in_array($input[$flag] ?? null, ['0', '1'], true)) {
                throw new \InvalidArgumentException('Invalid GraphQL policy flag');
            }
        }
        $networks = trim((string) ($input['networks'] ?? ''));
        $networkList = $networks === '' ? [] : Networks::parse($networks);
        $mode = (string) ($input['integration_mode'] ?? 'any');
        if (!in_array($mode, ['any', 'allowlist'], true)) {
            throw new \InvalidArgumentException('Invalid integration mode');
        }
        $rawIds = trim((string) ($input['integration_ids'] ?? ''));
        if (strlen($rawIds) > 2048) {
            throw new \InvalidArgumentException('Too many integration IDs');
        }
        $ids = [];
        if ($rawIds !== '') {
            foreach (preg_split('/[\s,]+/', $rawIds, -1, PREG_SPLIT_NO_EMPTY) as $value) {
                if (!preg_match('/^[1-9][0-9]*$/D', $value) || (int) $value > 2147483647) {
                    throw new \InvalidArgumentException('Invalid integration ID');
                }
                $ids[(int) $value] = (int) $value;
            }
        }
        if ($mode === 'allowlist' && $ids === []) {
            throw new \InvalidArgumentException('Allowlist requires integration IDs');
        }
        $max = filter_var($input['max_requests'] ?? '0', FILTER_VALIDATE_INT);
        $window = filter_var($input['window_seconds'] ?? '0', FILTER_VALIDATE_INT);
        if ($max === false || $window === false || $max < 0 || $max > 100000
            || $window < 0 || $window > 86400 || ($max === 0) !== ($window === 0)) {
            throw new \InvalidArgumentException('Invalid fixed-window rate limit');
        }
        $db = $this->resource->getConnection();
        $db->insertOnDuplicate($this->resource->getTableName(self::TABLE), [
            'field_key' => hash('sha256', $field), 'field_name' => $field,
            'is_enabled' => (int) $input['is_enabled'], 'deny_guest' => (int) $input['deny_guest'],
            'network_list' => json_encode($networkList), 'integration_mode' => $mode,
            'integration_ids' => json_encode(array_values($ids)),
            'integration_only' => (int) $input['integration_only'],
            'max_requests' => $max, 'window_seconds' => $window,
            'updated_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->cache->remove(self::CACHE);
    }

    public function remove(string $field): void
    {
        if (!self::validField($field)) {
            throw new \InvalidArgumentException('Invalid GraphQL root field');
        }
        $this->resource->getConnection()->delete($this->resource->getTableName(self::TABLE),
            ['field_key = ?' => hash('sha256', $field)]);
        $this->cache->remove(self::CACHE);
    }

    public function invalidateTransactionalCache(): void
    {
        $this->cache->remove(self::CACHE);
    }

    public static function validField(string $field): bool
    {
        return strlen($field) <= 255 && (bool) preg_match('/^(Query|Mutation)\.[_A-Za-z][_0-9A-Za-z]*$/D', $field);
    }
}
