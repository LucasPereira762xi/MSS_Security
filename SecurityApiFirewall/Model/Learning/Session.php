<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Learning;

use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;

class Session
{
    private const TABLE = 'mss_api_firewall_learning_run';

    public function __construct(private ResourceConnection $resource, private Settings $settings, private Clock $clock)
    {
    }

    public function start(int $days = 7, ?int $adminId = null): int
    {
        if ($days < 1 || $days > 30) {
            throw new \InvalidArgumentException('Learning duration must be 1–30 days');
        }
        $db = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        $db->beginTransaction();
        try {
            $existing = $db->fetchOne($db->select()->from($table, ['run_id'])
                ->where('status = ?', 'active')->forUpdate()->limit(1));
            if ($existing !== false) {
                throw new \LogicException('A learning run is already active');
            }
            $now = $this->clock->now();
            $db->insert($table, ['status' => 'active', 'active_slot' => 1, 'started_at' => $now,
                'ends_at' => $now + $days * 86400, 'started_by' => $adminId]);
            $id = (int) $db->lastInsertId($table);
            $db->commit();
        } catch (\Throwable $exception) {
            $db->rollBack();
            throw $exception;
        }
        try {
            $this->settings->setLearningEnabled(true);
        } catch (\Throwable $exception) {
            $db->update($table, ['status' => 'ended', 'active_slot' => null,
                'ended_at' => $this->clock->now()], ['run_id = ?' => $id]);
            throw $exception;
        }
        return $id;
    }

    public function activeId(): ?int
    {
        if (!$this->settings->isLearningEnabled()) {
            return null;
        }
        $now = $this->clock->now();
        $db = $this->resource->getConnection();
        $id = $db->fetchOne($db->select()->from($this->resource->getTableName(self::TABLE), ['run_id'])
            ->where('status = ?', 'active')->where('ends_at > ?', $now)
            ->order('run_id DESC')->limit(1));
        return $id === false ? null : (int) $id;
    }

    public function mode(): ?string
    {
        if (!$this->settings->isLearningEnabled()) {
            return null;
        }
        return $this->activeId() === null ? 'observe' : 'learning';
    }

    public function status(): array
    {
        return $this->run(null);
    }

    public function recent(int $limit = 20): array
    {
        $db = $this->resource->getConnection();
        return $db->fetchAll($db->select()->from($this->resource->getTableName(self::TABLE),
            ['run_id', 'status', 'started_at', 'ends_at'])->order('run_id DESC')
            ->limit(max(1, min($limit, 100))));
    }

    public function run(?int $runId): array
    {
        $db = $this->resource->getConnection();
        $query = $db->select()->from($this->resource->getTableName(self::TABLE));
        if ($runId !== null) {
            $query->where('run_id = ?', $runId);
        } else {
            $query->order('run_id DESC');
        }
        $row = $db->fetchRow($query->limit(1));
        if (!$row) {
            return ['status' => 'not_started'];
        }
        $row['run_id'] = (int) $row['run_id'];
        $row['started_at'] = (int) $row['started_at'];
        $row['ends_at'] = (int) $row['ends_at'];
        if ($row['status'] === 'active' && $row['ends_at'] <= $this->clock->now()) {
            $row['status'] = 'expired';
        }
        return $row;
    }

    public function finish(?int $adminId = null): bool
    {
        return $this->close('ended', false, $adminId);
    }

    public function finishExpired(): bool
    {
        $changed = $this->close('expired', true);
        if (!$changed && $this->settings->isLearningEnabled() && $this->activeId() === null) {
            $this->settings->setObserve(true);
            $this->settings->setLearningEnabled(false);
        }
        return $changed;
    }

    private function close(string $status, bool $onlyExpired = false, ?int $adminId = null): bool
    {
        $db = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        $where = ['status = ?' => 'active'];
        if ($onlyExpired) {
            $where['ends_at <= ?'] = $this->clock->now();
        }
        $changed = $db->update($table, ['status' => $status, 'active_slot' => null,
            'ended_at' => $this->clock->now(),
            'ended_by' => $adminId], $where);
        if ($changed === 0) {
            return false;
        }
        $this->settings->setObserve(true);
        $this->settings->setLearningEnabled(false);
        return true;
    }
}
