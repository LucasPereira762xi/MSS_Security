<?php
declare(strict_types=1);

namespace MSS\Security\Model;

use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;

class RecordRepository implements RecordPublisherInterface
{
    private const PAGE_SIZE = 20;

    private ResourceConnection $resource;
    private RecordInput $input;

    public function __construct(ResourceConnection $resource, RecordInput $input)
    {
        $this->resource = $resource;
        $this->input = $input;
    }

    public function publishEvent(string $source, string $type, string $description, string $severity): void
    {
        $row = $this->input->event($source, $type, $description, $severity);
        $row['created_at'] = gmdate('Y-m-d H:i:s');
        $this->resource->getConnection()->insert($this->resource->getTableName('mss_security_event'), $row);
    }

    public function publishNotification(string $source, string $title, string $message, string $severity): void
    {
        $row = $this->input->notification($source, $title, $message, $severity);
        $row['created_at'] = gmdate('Y-m-d H:i:s');
        $row['is_read'] = 0;
        $this->resource->getConnection()->insert($this->resource->getTableName('mss_security_notification'), $row);
    }

    public function events(array $query): array
    {
        $filters = $this->input->filters($query);
        $db = $this->resource->getConnection();
        $select = $db->select()->from($this->resource->getTableName('mss_security_event'));
        if ($filters['source'] !== '') {
            $select->where('source = ?', $filters['source']);
        }
        if ($filters['severity'] !== '') {
            $select->where('severity = ?', $filters['severity']);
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
        $select = $this->resource->getConnection()->select()
            ->from($this->resource->getTableName('mss_security_notification'));
        return $this->page($select, max(1, min($page, 1000000)));
    }

    public function markRead(int $id): bool
    {
        if ($id < 1) {
            return false;
        }
        $db = $this->resource->getConnection();
        return $db->update($this->resource->getTableName('mss_security_notification'), ['is_read' => 1],
            ['entity_id = ?' => $id, 'is_read = ?' => 0]) > 0;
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
