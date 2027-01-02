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
        $success = "outcome IN ('native_success', 'would_block')";
        $rows = $db->fetchAll("SELECT protocol, route_template, http_method,
            SUM(CASE WHEN $success THEN request_count ELSE 0 END) AS success,
            SUM(CASE WHEN outcome = 'native_failure' THEN request_count ELSE 0 END) AS native_failure,
            SUM(CASE WHEN outcome = 'would_block' THEN request_count ELSE 0 END) AS would_block,
            SUM(CASE WHEN $success AND actor_type = 'guest' THEN request_count ELSE 0 END) AS guest_success,
            COUNT(DISTINCT CASE WHEN $success THEN hour_start ELSE NULL END) AS observed_hours,
            MIN(first_seen_at) AS first_seen_at, MAX(last_seen_at) AS last_seen_at
            FROM $table WHERE run_id = ? GROUP BY protocol, route_template, http_method", [$runId]);
        $result = [];
        foreach ($rows as $row) {
            $key = $row['protocol'] . '|' . $row['route_template'] . '|' . $row['http_method'];
            $result[$key] = ['protocol' => $row['protocol'], 'route_template' => $row['route_template'],
                'http_method' => $row['http_method'], 'success' => (int) $row['success'],
                'native_failure' => (int) $row['native_failure'],
                'would_block' => (int) $row['would_block'],
                'guest_success' => (int) $row['guest_success'], 'peak_hour' => 0,
                'observed_hours' => (int) $row['observed_hours'],
                'first_seen_at' => (int) $row['first_seen_at'],
                'last_seen_at' => (int) $row['last_seen_at'], 'integration_ids' => []];
        }
        $peaks = $db->fetchAll("SELECT protocol, route_template, http_method,
            MAX(hour_success) AS peak_hour FROM (
                SELECT protocol, route_template, http_method, hour_start,
                    SUM(request_count) AS hour_success FROM $table
                WHERE run_id = ? AND $success
                GROUP BY protocol, route_template, http_method, hour_start
            ) AS hourly GROUP BY protocol, route_template, http_method", [$runId]);
        foreach ($peaks as $row) {
            $key = $row['protocol'] . '|' . $row['route_template'] . '|' . $row['http_method'];
            $result[$key]['peak_hour'] = (int) $row['peak_hour'];
        }
        $integrations = $db->fetchAll("SELECT DISTINCT protocol, route_template, http_method,
            integration_id FROM $table WHERE run_id = ? AND actor_type = 'integration'
            AND integration_id > 0 AND $success", [$runId]);
        foreach ($integrations as $row) {
            $key = $row['protocol'] . '|' . $row['route_template'] . '|' . $row['http_method'];
            $result[$key]['integration_ids'][] = (int) $row['integration_id'];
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
