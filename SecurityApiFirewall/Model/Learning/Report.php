<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Learning;

use Magento\Framework\App\ResourceConnection;

class Report
{
    private const TABLE = 'mss_api_firewall_learning_hour';

    public function __construct(private ResourceConnection $resource)
    {
    }

    public function summary(int $runId): array
    {
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName(self::TABLE));
        $rows = $db->fetchAll("SELECT outcome, SUM(request_count) AS requests,
            MIN(first_seen_at) AS first_seen_at, MAX(last_seen_at) AS last_seen_at
            FROM $table WHERE run_id = ? GROUP BY outcome", [$runId]);
        $result = ['native_success' => 0, 'native_failure' => 0, 'would_block' => 0,
            'first_seen_at' => null, 'last_seen_at' => null];
        foreach ($rows as $row) {
            $result[$row['outcome']] = (int) $row['requests'];
            $first = (int) $row['first_seen_at'];
            $last = (int) $row['last_seen_at'];
            $result['first_seen_at'] = $result['first_seen_at'] === null
                ? $first : min($result['first_seen_at'], $first);
            $result['last_seen_at'] = $result['last_seen_at'] === null
                ? $last : max($result['last_seen_at'], $last);
        }
        return $result;
    }

    public function usage(int $runId): array
    {
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName(self::TABLE));
        $rows = $db->fetchAll("SELECT protocol, route_template, http_method, hour_start, actor_type,
            integration_id, outcome, SUM(request_count) AS requests,
            MIN(first_seen_at) AS first_seen_at, MAX(last_seen_at) AS last_seen_at
            FROM $table WHERE run_id = ? GROUP BY protocol, route_template, http_method,
                hour_start, actor_type, integration_id, outcome", [$runId]);
        $result = [];
        $hourly = [];
        foreach ($rows as $row) {
            $key = $row['protocol'] . '|' . $row['route_template'] . '|' . $row['http_method'];
            if (!isset($result[$key])) {
                $result[$key] = ['protocol' => $row['protocol'], 'route_template' => $row['route_template'],
                    'http_method' => $row['http_method'], 'success' => 0, 'native_failure' => 0,
                    'would_block' => 0, 'guest_success' => 0, 'peak_hour' => 0,
                    'observed_hours' => 0, 'first_seen_at' => null, 'last_seen_at' => null,
                    'integration_ids' => []];
            }
            $count = (int) $row['requests'];
            $success = in_array($row['outcome'], ['native_success', 'would_block'], true);
            if ($success) {
                $result[$key]['success'] += $count;
                $hourly[$key][(int) $row['hour_start']] = ($hourly[$key][(int) $row['hour_start']] ?? 0) + $count;
                if ($row['actor_type'] === 'guest') {
                    $result[$key]['guest_success'] += $count;
                }
                if ($row['actor_type'] === 'integration' && (int) $row['integration_id'] > 0) {
                    $result[$key]['integration_ids'][(int) $row['integration_id']] = (int) $row['integration_id'];
                }
            }
            if ($row['outcome'] === 'native_failure' || $row['outcome'] === 'would_block') {
                $result[$key][$row['outcome']] += $count;
            }
            $first = (int) $row['first_seen_at'];
            $last = (int) $row['last_seen_at'];
            $result[$key]['first_seen_at'] = $result[$key]['first_seen_at'] === null
                ? $first : min($result[$key]['first_seen_at'], $first);
            $result[$key]['last_seen_at'] = $result[$key]['last_seen_at'] === null
                ? $last : max($result[$key]['last_seen_at'], $last);
        }
        foreach ($result as $key => &$item) {
            $item['peak_hour'] = empty($hourly[$key]) ? 0 : max($hourly[$key]);
            $item['observed_hours'] = count($hourly[$key] ?? []);
            $item['integration_ids'] = array_values($item['integration_ids']);
        }
        return $result;
    }

    public function rows(int $runId, int $page = 1, int $size = 20): array
    {
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName(self::TABLE));
        $size = max(1, min($size, 100));
        $offset = (max(1, min($page, 10000)) - 1) * $size;
        return $db->fetchAll("SELECT protocol, route_template, http_method, actor_type, integration_id,
            outcome, hour_start, request_count, first_seen_at, last_seen_at FROM $table WHERE run_id = ?
            ORDER BY hour_start DESC, route_template, http_method LIMIT $size OFFSET $offset", [$runId]);
    }
}
