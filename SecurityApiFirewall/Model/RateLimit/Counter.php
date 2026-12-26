<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\RateLimit;

use Magento\Framework\App\ResourceConnection;

class Counter
{
    private const TABLE = 'mss_api_firewall_rate_bucket';

    public function __construct(private ResourceConnection $resource)
    {
    }

    public function increment(string $bucketKey, int $windowStart, int $resetAt): int
    {
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName(self::TABLE));
        $db->beginTransaction();
        try {
            $db->query('INSERT INTO ' . $table . ' (bucket_key, window_start, reset_at, request_count) '
                . 'VALUES (?, ?, ?, 1) ON DUPLICATE KEY UPDATE request_count = LEAST(request_count + 1, 100001)',
                [$bucketKey, $windowStart, $resetAt]);
            $count = (int) $db->fetchOne('SELECT request_count FROM ' . $table
                . ' WHERE bucket_key = ? FOR UPDATE', [$bucketKey]);
            $db->commit();
            return $count;
        } catch (\Throwable $exception) {
            $db->rollBack();
            throw $exception;
        }
    }

    public function purgeExpired(int $before, int $batchSize = 1000): int
    {
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName(self::TABLE));
        $batchSize = max(1, min(1000, $batchSize));
        return $db->query('DELETE FROM ' . $table . ' WHERE reset_at < ? ORDER BY reset_at LIMIT '
            . $batchSize, [$before])->rowCount();
    }
}
