<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use Psr\Log\LoggerInterface;

class EndpointCatalog
{
    private const TABLE = 'mss_api_firewall_endpoint';
    private const PAGE_SIZE = 25;

    private ResourceConnection $resource;
    private RestEndpointDiscovery $discovery;
    private CatalogDiff $diff;
    private RecordPublisherInterface $publisher;
    private LoggerInterface $logger;

    public function __construct(
        ResourceConnection $resource,
        RestEndpointDiscovery $discovery,
        CatalogDiff $diff,
        RecordPublisherInterface $publisher,
        LoggerInterface $logger
    ) {
        $this->resource = $resource;
        $this->discovery = $discovery;
        $this->diff = $diff;
        $this->publisher = $publisher;
        $this->logger = $logger;
    }

    /** @return array{discovered:int, changed:int, stale:int} */
    public function refresh(): array
    {
        $rows = array_values($this->discovery->discover());
        $db = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        $stateTable = $this->resource->getTableName('mss_api_firewall_catalog_state');
        $db->beginTransaction();
        try {
            $existing = $db->fetchAll($db->select()->from($table));
            $changes = $this->diff->changes($existing, $rows);
            $stale = $this->diff->staleKeys($existing, $rows);
            $now = gmdate('Y-m-d H:i:s');
            foreach ($changes as $row) {
                $row['status'] = 'present';
                $row['updated_at'] = $now;
                $db->insertOnDuplicate($table, $row,
                    ['route_template', 'http_method', 'service_class', 'service_method', 'acl_resources',
                        'access_type', 'is_secure', 'status', 'updated_at']);
            }
            if ($stale) {
                $db->update($table, ['status' => 'stale', 'updated_at' => $now], ['route_key IN (?)' => $stale]);
            }
            $db->insertOnDuplicate($stateTable, ['entity_id' => 1, 'refreshed_at' => $now,
                'discovered_count' => count($rows)], ['refreshed_at', 'discovered_count']);
            $db->commit();
        } catch (\Throwable $exception) {
            $db->rollBack();
            throw $exception;
        }
        if ($changes || $stale) {
            try {
                $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.catalog.refreshed',
                    'REST endpoint catalog changed', 'info',
                    ['actor_type' => 'system', 'metadata' => ['changed' => count($changes), 'stale' => count($stale)]]);
            } catch (\Throwable $exception) {
                $this->logger->warning('API catalog event publication failed', ['exception' => get_class($exception)]);
            }
        }
        return ['discovered' => count($rows), 'changed' => count($changes), 'stale' => count($stale)];
    }

    /** @return array{items:array, total:int, page:int, pages:int, last_updated:?string} */
    public function listing(array $filters): array
    {
        $db = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        $select = $db->select()->from($table);
        if ($filters['path'] !== '') {
            $select->where('route_template LIKE ?', '%' . addcslashes($filters['path'], '%_\\') . '%');
        }
        foreach (['http_method' => 'method', 'access_type' => 'access', 'status' => 'status'] as $column => $filter) {
            if ($filters[$filter] !== '') {
                $select->where($column . ' = ?', $filters[$filter]);
            }
        }
        $total = (int) $db->fetchOne($db->select()->from($select, ['total' => 'COUNT(*)']));
        $pages = max(1, (int) ceil($total / self::PAGE_SIZE));
        $page = min($filters['page'], $pages);
        $select->order('route_template ASC')->order('http_method ASC')->limitPage($page, self::PAGE_SIZE);
        $lastUpdated = $db->fetchOne($db->select()->from(
            $this->resource->getTableName('mss_api_firewall_catalog_state'), ['refreshed_at'])->where('entity_id = ?', 1));
        return ['items' => $db->fetchAll($select), 'total' => $total, 'page' => $page,
            'pages' => $pages, 'last_updated' => $lastUpdated ?: null];
    }
}
