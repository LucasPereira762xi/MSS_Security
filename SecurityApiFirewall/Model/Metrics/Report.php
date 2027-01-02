<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Metrics;

use Magento\Framework\App\ResourceConnection;

class Report
{
    public function __construct(private ResourceConnection $resource)
    {
    }

    public function summary(int $hours, int $now, ?string $protocol = null): array
    {
        [$db, $table, $where, $params] = $this->range($hours, $now, $protocol);
        $row = $db->fetchRow("SELECT COALESCE(SUM(request_count), 0) AS total,
            COALESCE(SUM(CASE WHEN result_type = 'mss_blocked' THEN request_count ELSE 0 END), 0) AS mss_blocked,
            COALESCE(SUM(CASE WHEN result_type = 'would_block' THEN request_count ELSE 0 END), 0) AS would_block,
            COALESCE(SUM(CASE WHEN result_type = 'native_failure' THEN request_count ELSE 0 END), 0) AS native_failure,
            COALESCE(SUM(CASE WHEN actor_type = 'guest' THEN request_count ELSE 0 END), 0) AS guest,
            COALESCE(SUM(CASE WHEN actor_type = 'integration' THEN request_count ELSE 0 END), 0) AS integration,
            COALESCE(SUM(latency_total_ms), 0) AS latency_total_ms,
            COALESCE(SUM(latency_samples), 0) AS latency_samples,
            MAX(last_seen_at) AS last_seen_at
            FROM $table WHERE $where", $params);
        $result = [];
        foreach (['total', 'mss_blocked', 'would_block', 'native_failure', 'guest', 'integration'] as $field) {
            $result[$field] = (int) ($row[$field] ?? 0);
        }
        $samples = (int) ($row['latency_samples'] ?? 0);
        $result['average_ms'] = $samples > 0 ? round((int) $row['latency_total_ms'] / $samples, 1) : 0.0;
        $result['last_seen_at'] = $row['last_seen_at'] === null ? null : (int) $row['last_seen_at'];
        return $result;
    }

    public function endpointCount(int $hours, int $now, ?string $protocol = null): int
    {
        [$db, $table, $where, $params] = $this->range($hours, $now, $protocol);
        return (int) $db->fetchOne("SELECT COUNT(*) FROM (SELECT protocol, route_template, http_method FROM $table
            WHERE $where GROUP BY protocol, route_template, http_method) endpoints", $params);
    }

    public function topEndpoints(int $hours, int $now, int $page = 1, int $pageSize = 20,
        ?string $protocol = null): array
    {
        [$db, $table, $where, $params] = $this->range($hours, $now, $protocol);
        $page = max(1, min($page, 10000));
        $size = max(1, min($pageSize, 100));
        $offset = ($page - 1) * $size;
        $rows = $db->fetchAll("SELECT protocol, route_template, http_method, SUM(request_count) AS requests,
            SUM(CASE WHEN result_type = 'mss_blocked' THEN request_count ELSE 0 END) AS blocked,
            SUM(CASE WHEN result_type = 'would_block' THEN request_count ELSE 0 END) AS would_block,
            MAX(last_seen_at) AS last_seen_at
            FROM $table WHERE $where
            GROUP BY protocol, route_template, http_method ORDER BY requests DESC, route_template, http_method
            LIMIT $size OFFSET $offset", $params);
        foreach ($rows as &$row) {
            foreach (['requests', 'blocked', 'would_block', 'last_seen_at'] as $field) {
                $row[$field] = (int) $row[$field];
            }
        }
        return $rows;
    }

    private function range(int $hours, int $now, ?string $protocol): array
    {
        $hours = max(1, min($hours, 24 * 365));
        $end = intdiv(max(0, $now), 3600) * 3600 + 3600;
        $start = max(0, $end - $hours * 3600);
        $db = $this->resource->getConnection();
        $where = 'hour_start >= ? AND hour_start < ?';
        $params = [$start, $end];
        if (in_array($protocol, ['rest', 'graphql'], true)) {
            $where .= ' AND protocol = ?';
            $params[] = $protocol;
        }
        return [$db, $db->quoteIdentifier($this->resource->getTableName('mss_api_firewall_metric_hour')),
            $where, $params];
    }
}
