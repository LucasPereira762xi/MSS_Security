<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Metrics;

use Magento\Framework\App\ResourceConnection;

class Recorder
{
    private const TABLE = 'mss_api_firewall_metric_hour';

    public function __construct(private ResourceConnection $resource)
    {
    }

    public function record(string $template, string $method, string $actor, string $result,
        int $durationMs, int $now, string $protocol = 'rest'): void
    {
        $template = $this->safeTemplate($template);
        $method = in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], true) ? $method : '_other';
        $actor = in_array($actor, ['guest', 'customer', 'admin', 'integration'], true) ? $actor : 'unknown';
        $result = in_array($result, ['allowed', 'native_failure', 'mss_blocked', 'would_block'], true)
            ? $result : 'native_failure';
        $hour = intdiv(max(0, $now), 3600) * 3600;
        $durationMs = max(0, min($durationMs, 3600000));
        $protocol = $protocol === 'graphql' ? 'graphql' : 'rest';
        $key = hash('sha256', ($protocol === 'graphql' ? 'graphql|' : '')
            . $hour . '|' . $template . '|' . $method . '|' . $actor . '|' . $result);
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName(self::TABLE));
        $db->query("INSERT INTO $table (metric_key, hour_start, route_template, http_method, actor_type,
            result_type, request_count, latency_total_ms, latency_samples, last_seen_at, protocol)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?, 1, ?, ?)
            ON DUPLICATE KEY UPDATE request_count = request_count + 1,
                latency_total_ms = latency_total_ms + VALUES(latency_total_ms),
                latency_samples = latency_samples + 1,
                last_seen_at = GREATEST(last_seen_at, VALUES(last_seen_at))",
            [$key, $hour, $template, $method, $actor, $result, $durationMs, $now, $protocol]);
    }

    public function purge(int $before, int $limit = 1000): int
    {
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName(self::TABLE));
        return $db->query("DELETE FROM $table WHERE hour_start < ? ORDER BY hour_start LIMIT " . max(1, min($limit, 1000)),
            [$before])->rowCount();
    }

    private function safeTemplate(string $template): string
    {
        if ($template === '' || $template[0] !== '/' || strlen($template) > 1024
            || strpbrk($template, "?#\\\r\n") !== false) {
            return '_unknown';
        }
        return $template;
    }
}
