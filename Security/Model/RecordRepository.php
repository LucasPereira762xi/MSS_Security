<?php
declare(strict_types=1);

namespace MSS\Security\Model;

use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use Psr\Log\LoggerInterface;

class RecordRepository implements RecordPublisherInterface
{
    private const PAGE_SIZE = 20;
    private ResourceConnection $resource;
    private RecordInput $input;
    private LoggerInterface $logger;

    public function __construct(ResourceConnection $resource, RecordInput $input, LoggerInterface $logger)
    {
        $this->resource = $resource;
        $this->input = $input;
        $this->logger = $logger;
    }

    public function publishEvent(string $source, string $type, string $description, string $severity, array $context = []): ?int
    {
        $row = $this->input->event($source, $type, $description, $severity, $context);
        $row['created_at'] = gmdate('Y-m-d H:i:s');
        $row['occurred_at'] ??= $row['created_at'];
        try {
            $db = $this->resource->getConnection();
            $db->insert($this->resource->getTableName('mss_security_event'), $row);
            return $this->insertId($db);
        } catch (\PDOException | \Zend_Db_Exception $exception) {
            $this->failure('event', $source, $type, $exception);
            return null;
        }
    }

    public function publishNotification(string $source, string $title, string $message, string $severity, array $context = []): ?int
    {
        $row = $this->input->notification($source, $title, $message, $severity, $context);
        $now = gmdate('Y-m-d H:i:s');
        $row['created_at'] = $now;
        $row['updated_at'] = $now;
        $row['is_read'] = 0;
        $row['occurrences'] = 1;
        $key = $row['deduplication_key'];
        $row['active_hash'] = $key === null ? null : hash('sha256', json_encode([$row['source'], $row['store_id'], $key], JSON_THROW_ON_ERROR));
        try {
            $db = $this->resource->getConnection();
            $table = $this->resource->getTableName('mss_security_notification');
            if ($row['event_id'] !== null) {
                $exists = $db->fetchOne($db->select()->from($this->resource->getTableName('mss_security_event'), ['entity_id'])
                    ->where('entity_id = ?', $row['event_id'])->limit(1));
                if (!$exists) {
                    throw new \InvalidArgumentException('Related MSS event does not exist');
                }
            }
            if ($row['active_hash'] === null) {
                $db->insert($table, $row);
            } else {
                $db->update($table, ['active_hash' => null], [
                    'active_hash = ?' => $row['active_hash'], 'is_read = ?' => 0,
                    'expires_at <= ?' => $now,
                ]);
                $fields = ['entity_id' => new \Zend_Db_Expr('LAST_INSERT_ID(entity_id)'),
                    'occurrences' => new \Zend_Db_Expr('occurrences + 1'),
                    'severity' => new \Zend_Db_Expr("CASE WHEN FIELD(VALUES(severity), 'info', 'warning', 'critical') > FIELD(severity, 'info', 'warning', 'critical') THEN VALUES(severity) ELSE severity END")];
                foreach (['title', 'message', 'code', 'event_id', 'action_required', 'action_label', 'action_route',
                    'action_params', 'action_resource', 'expires_at', 'metadata', 'updated_at'] as $field) {
                    $fields[] = $field;
                }
                $db->insertOnDuplicate($table, $row, $fields);
            }
            return $this->insertId($db);
        } catch (\PDOException | \Zend_Db_Exception $exception) {
            $this->failure('notification', $source, $row['code'] ?? '', $exception);
            return null;
        }
    }

    public function events(array $query): array
    {
        $filters = $this->input->filters($query);
        $db = $this->resource->getConnection();
        $select = $db->select()->from($this->resource->getTableName('mss_security_event'));
        foreach (['source', 'severity', 'type'] as $field) {
            if ($filters[$field] !== '') {
                $select->where($field . ' = ?', $filters[$field]);
            }
        }
        if ($filters['from'] !== '') {
            $select->where('created_at >= ?', $filters['from'] . ' 00:00:00');
        }
        if ($filters['to'] !== '') {
            $select->where('created_at <= ?', $filters['to'] . ' 23:59:59');
        }
        return $this->page($select, $filters['page']);
    }

    public function notifications(int $page): array
    {
        $select = $this->resource->getConnection()->select()->from($this->resource->getTableName('mss_security_notification'));
        return $this->page($select, max(1, min($page, 1000000)));
    }

    public function markRead(int $id): bool
    {
        if ($id < 1) {
            return false;
        }
        $db = $this->resource->getConnection();
        return $db->update($this->resource->getTableName('mss_security_notification'),
            ['is_read' => 1, 'active_hash' => null, 'updated_at' => gmdate('Y-m-d H:i:s')],
            ['entity_id = ?' => $id, 'is_read = ?' => 0]) > 0;
    }

    public function purgeEvents(string $cutoff, int $batchSize = 1000, int $maxBatches = 10): int
    {
        $db = $this->resource->getConnection();
        $table = $this->resource->getTableName('mss_security_event');
        $deleted = 0;
        for ($batch = 0; $batch < $maxBatches; ++$batch) {
            $ids = $db->fetchCol($db->select()->from($table, ['entity_id'])->where('created_at < ?', $cutoff)
                ->order('created_at ASC')->limit($batchSize));
            if (!$ids) {
                break;
            }
            $deleted += $db->delete($table, ['entity_id IN (?)' => $ids, 'created_at < ?' => $cutoff]);
            if (count($ids) < $batchSize) {
                break;
            }
        }
        return $deleted;
    }

    private function insertId($db): ?int
    {
        $id = (int) $db->fetchOne('SELECT LAST_INSERT_ID()');
        return $id > 0 ? $id : null;
    }

    private function failure(string $operation, string $source, string $identifier, \Exception $exception): void
    {
        $this->logger->error('MSS record persistence failed: ' . $operation,
            ['source' => $source, 'identifier' => $identifier, 'category' => get_class($exception)]);
    }

    private function page($select, int $page): array
    {
        $db = $this->resource->getConnection();
        $total = (int) $db->fetchOne($db->select()->from($select, ['count' => 'COUNT(*)']));
        $pages = max(1, (int) ceil($total / self::PAGE_SIZE));
        $page = min($page, $pages);
        $select->order('created_at DESC')->order('entity_id DESC')->limitPage($page, self::PAGE_SIZE);
        return ['items' => $db->fetchAll($select), 'total' => $total, 'page' => $page, 'pages' => $pages];
    }
}
