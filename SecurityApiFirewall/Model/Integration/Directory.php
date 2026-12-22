<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Integration;

use Magento\Integration\Model\Integration;
use Magento\Framework\App\ResourceConnection;

class Directory
{
    public function __construct(private ResourceConnection $resource)
    {
    }

    public function isActive(int $id): bool
    {
        if ($id <= 0) {
            return false;
        }
        $db = $this->resource->getConnection();
        $select = $db->select()->from($this->resource->getTableName('integration'), [Integration::ID])
            ->where(Integration::ID . ' = ?', $id)
            ->where(Integration::STATUS . ' = ?', Integration::STATUS_ACTIVE)->limit(1);
        return (int) $db->fetchOne($select) === $id;
    }

    /** @return array<int, array{value: int, label: string}> */
    public function activeOptions(): array
    {
        $db = $this->resource->getConnection();
        $select = $db->select()->from($this->resource->getTableName('integration'),
            [Integration::ID, Integration::NAME])
            ->where(Integration::STATUS . ' = ?', Integration::STATUS_ACTIVE)
            ->order(Integration::NAME . ' ASC');
        $options = [];
        foreach ($db->fetchAll($select) as $integration) {
            $options[] = ['value' => (int) $integration[Integration::ID],
                'label' => (string) __('#%1 %2 (Active)',
                    (int) $integration[Integration::ID], (string) $integration[Integration::NAME])];
        }
        return $options;
    }
}
