<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\History;

use Magento\Framework\App\ResourceConnection;

class Report
{
    public function __construct(private ResourceConnection $resource)
    {
    }

    public function summary(int $hours, int $now): array
    {
        $hours = max(1, min($hours, 24 * 365));
        $end = intdiv(max(0, $now), 3600) * 3600 + 3600;
        $start = max(0, $end - $hours * 3600);
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName('mss_api_firewall_blocked_hour'));
        $row = $db->fetchRow("SELECT COALESCE(SUM(recorded_count), 0) AS recorded,
            COALESCE(SUM(dropped_count), 0) AS dropped FROM $table
            WHERE hour_start >= ? AND hour_start < ?", [$start, $end]);
        return ['recorded' => (int) ($row['recorded'] ?? 0), 'dropped' => (int) ($row['dropped'] ?? 0)];
    }
}
