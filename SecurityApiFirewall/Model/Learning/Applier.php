<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Learning;

use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository as GraphQlPolicies;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;

class Applier
{
    private const TABLE = 'mss_api_firewall_learning_application';

    public function __construct(private ResourceConnection $resource, private Session $session,
        private Recommendations $recommendations, private RuleRepository $restRates,
        private GraphQlPolicies $graphQlPolicies, private RecordPublisherInterface $publisher)
    {
    }

    public static function currentHash(?array $current): string
    {
        return hash('sha256', json_encode($current, JSON_THROW_ON_ERROR));
    }

    public function applications(int $runId): array
    {
        $db = $this->resource->getConnection();
        return $db->fetchAll($db->select()->from($this->resource->getTableName(self::TABLE))
            ->where('run_id = ?', $runId)->order('application_id DESC'));
    }

    public function apply(int $runId, string $suggestionId, string $expectedCurrentHash, int $adminId): bool
    {
        if ($adminId < 1 || !in_array($this->session->run($runId)['status'], ['ended', 'expired'], true)) {
            throw new \LogicException('Learning run must be finished before applying suggestions');
        }
        $suggestion = null;
        foreach ($this->recommendations->forRun($runId) as $item) {
            if ($item['id'] === $suggestionId) {
                $suggestion = $item;
                break;
            }
        }
        if ($suggestion === null || $suggestion['kind'] !== 'hourly_rate' || !$suggestion['actionable']) {
            throw new \InvalidArgumentException('Suggestion is not applicable');
        }
        $db = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        $proposed = $suggestion['proposed'];
        $lock = $this->lockScope($suggestion);
        $mutated = false;
        try {
            $db->beginTransaction();
            try {
                $existing = $db->fetchOne($db->select()->from($table, ['application_id'])
                    ->where('suggestion_id = ?', $suggestionId)->limit(1));
                if ($existing !== false) {
                    $db->rollBack();
                    return false;
                }
                $overlap = $db->fetchOne($db->select()->from($table, ['application_id'])
                    ->where('protocol = ?', $suggestion['protocol'])
                    ->where('route_template = ?', $suggestion['route_template'])
                    ->where('http_method = ?', $suggestion['http_method'])
                    ->where('status = ?', 'applied')->limit(1));
                if ($overlap !== false) {
                    throw new \LogicException('Another learning suggestion already controls this rate rule');
                }
                $previous = $this->livePolicy($suggestion, true);
                if (self::currentHash($previous['rate']) !== $expectedCurrentHash
                    || self::currentHash($suggestion['current']) !== $expectedCurrentHash) {
                    throw new \LogicException('Policy changed since suggestion was displayed');
                }
                $db->insert($table, ['run_id' => $runId, 'suggestion_id' => $suggestionId,
                    'protocol' => $suggestion['protocol'], 'route_template' => $suggestion['route_template'],
                    'http_method' => $suggestion['http_method'], 'status' => 'applied',
                    'previous_json' => json_encode($previous, JSON_THROW_ON_ERROR),
                    'proposed_json' => json_encode($proposed, JSON_THROW_ON_ERROR),
                    'applied_at' => time(), 'applied_by' => $adminId]);
                $mutated = true;
                $this->writePolicy($suggestion, $proposed, $previous['full'] ?? null);
                $db->commit();
            } catch (\Throwable $exception) {
                $db->rollBack();
                throw $exception;
            }
        } finally {
            if ($mutated) {
                $this->invalidateCache($suggestion);
            }
            $this->unlockScope($lock);
        }
        $this->audit('api.learning.suggestion_applied', $suggestion, $adminId);
        return true;
    }

    public function revert(int $applicationId, int $adminId): bool
    {
        if ($applicationId < 1 || $adminId < 1) {
            throw new \InvalidArgumentException('Invalid application or administrator');
        }
        $db = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        $row = $db->fetchRow($db->select()->from($table)->where('application_id = ?', $applicationId));
        if (!$row || $row['status'] !== 'applied') {
            return false;
        }
        $suggestion = ['protocol' => $row['protocol'], 'route_template' => $row['route_template'],
            'http_method' => $row['http_method']];
        $lock = $this->lockScope($suggestion);
        $mutated = false;
        try {
            $db->beginTransaction();
            try {
                $row = $db->fetchRow($db->select()->from($table)
                    ->where('application_id = ?', $applicationId)->forUpdate());
                if (!$row || $row['status'] !== 'applied') {
                    $db->rollBack();
                    return false;
                }
                $proposed = json_decode((string) $row['proposed_json'], true, 512, JSON_THROW_ON_ERROR);
                $previous = json_decode((string) $row['previous_json'], true, 512, JSON_THROW_ON_ERROR);
                $live = $this->livePolicy($suggestion, true);
                if (self::currentHash($live['rate']) !== self::currentHash($proposed)) {
                    $db->rollBack();
                    return false;
                }
                if ($suggestion['protocol'] === 'graphql' && !$previous['exists']
                    && ($live['full'] === null || (int) $live['full']['is_enabled'] !== 1
                        || (int) $live['full']['deny_guest'] !== 0
                        || (int) $live['full']['integration_only'] !== 0
                        || $live['full']['integration_mode'] !== 'any'
                        || json_decode((string) $live['full']['integration_ids'], true) !== []
                        || json_decode((string) $live['full']['network_list'], true) !== [])) {
                    $db->rollBack();
                    return false;
                }
                $mutated = true;
                if ($suggestion['protocol'] === 'graphql' && !$previous['exists']) {
                    $this->graphQlPolicies->remove(substr($suggestion['route_template'], 9));
                } else {
                    $this->writePolicy($suggestion, $previous['rate'], $live['full'] ?? null);
                }
                $db->update($table, ['status' => 'reverted', 'reverted_at' => time(),
                    'reverted_by' => $adminId], ['application_id = ?' => $applicationId, 'status = ?' => 'applied']);
                $db->commit();
            } catch (\Throwable $exception) {
                $db->rollBack();
                throw $exception;
            }
        } finally {
            if ($mutated) {
                $this->invalidateCache($suggestion);
            }
            $this->unlockScope($lock);
        }
        $this->audit('api.learning.suggestion_reverted', $suggestion, $adminId);
        return true;
    }

    private function livePolicy(array $suggestion, bool $lock = false): array
    {
        $db = $this->resource->getConnection();
        if ($suggestion['protocol'] === 'rest') {
            $key = hash('sha256', $suggestion['route_template'] . '|' . $suggestion['http_method']);
            $query = $db->select()->from($this->resource->getTableName('mss_api_firewall_rate_policy'),
                ['max_requests', 'window_seconds'])->where('policy_key = ?', $key)->limit(1);
            $row = $db->fetchRow($lock ? $query->forUpdate() : $query);
            return ['exists' => (bool) $row, 'rate' => $row ? ['max_requests' => (int) $row['max_requests'],
                'window_seconds' => (int) $row['window_seconds']] : null];
        }
        if ($suggestion['protocol'] !== 'graphql' || !str_starts_with($suggestion['route_template'], '/graphql/')) {
            throw new \InvalidArgumentException('Invalid suggestion protocol');
        }
        $field = substr($suggestion['route_template'], 9);
        $query = $db->select()->from($this->resource->getTableName('mss_api_firewall_graphql_policy'))
            ->where('field_key = ?', hash('sha256', $field))->limit(1);
        $row = $db->fetchRow($lock ? $query->forUpdate() : $query);
        if (!$row) {
            return ['exists' => false, 'rate' => null, 'full' => null];
        }
        return ['exists' => true, 'rate' => (int) $row['max_requests'] > 0
            ? ['max_requests' => (int) $row['max_requests'], 'window_seconds' => (int) $row['window_seconds']]
            : null, 'full' => $row];
    }

    private function writePolicy(array $suggestion, ?array $rate, ?array $full = null): void
    {
        if ($suggestion['protocol'] === 'rest') {
            $this->restRates->setRule('method', $suggestion['route_template'], $suggestion['http_method'],
                $rate['max_requests'] ?? null, $rate['window_seconds'] ?? null);
            return;
        }
        $field = substr($suggestion['route_template'], 9);
        $input = $full === null ? ['is_enabled' => '1', 'deny_guest' => '0', 'integration_only' => '0',
            'integration_mode' => 'any', 'integration_ids' => '', 'networks' => ''] : [
            'is_enabled' => (string) $full['is_enabled'], 'deny_guest' => (string) $full['deny_guest'],
            'integration_only' => (string) $full['integration_only'],
            'integration_mode' => (string) $full['integration_mode'],
            'integration_ids' => implode(',', json_decode((string) $full['integration_ids'], true) ?: []),
            'networks' => implode(',', json_decode((string) $full['network_list'], true) ?: [])];
        $input['max_requests'] = (string) ($rate['max_requests'] ?? 0);
        $input['window_seconds'] = (string) ($rate['window_seconds'] ?? 0);
        $this->graphQlPolicies->save($field, $input);
    }

    private function lockScope(array $suggestion): string
    {
        $name = 'mssaf' . substr(hash('sha256', implode('|', [$suggestion['protocol'],
            $suggestion['route_template'], $suggestion['http_method']])), 0, 58);
        if ((int) $this->resource->getConnection()->fetchOne('SELECT GET_LOCK(?, 10)', [$name]) !== 1) {
            throw new \RuntimeException('Timed out waiting for learning policy lock');
        }
        return $name;
    }

    private function unlockScope(string $name): void
    {
        $this->resource->getConnection()->fetchOne('SELECT RELEASE_LOCK(?)', [$name]);
    }

    private function invalidateCache(array $suggestion): void
    {
        try {
            if ($suggestion['protocol'] === 'rest') {
                $this->restRates->invalidateTransactionalCache();
                $this->restRates->snapshot();
            } else {
                $this->graphQlPolicies->invalidateTransactionalCache();
                $this->graphQlPolicies->snapshot();
            }
        } catch (\Throwable $ignored) {
            // A cache outage must not hide the committed database policy result.
        }
    }

    private function audit(string $event, array $suggestion, int $adminId): void
    {
        try {
            $this->publisher->publishEvent('MSS_SecurityApiFirewall', $event,
                'Learning suggestion changed', 'info', ['actor_type' => 'admin', 'actor_id' => $adminId,
                    'request_path' => $suggestion['route_template'],
                    'request_method' => $suggestion['http_method'],
                    'metadata' => ['protocol' => $suggestion['protocol']]]);
        } catch (\Throwable $ignored) {
            // Policy changes remain reversible even when event publication is unavailable.
        }
    }
}
