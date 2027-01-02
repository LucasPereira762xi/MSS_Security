<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\RateLimit;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use Psr\Log\LoggerInterface;

class RuleRepository
{
    private const TABLE = 'mss_api_firewall_rate_policy';
    private const CACHE_KEY = 'mss_api_firewall_rate_policy_v1';
    private const LAST_GOOD_KEY = 'mss_api_firewall_rate_policy_last_good_v1';
    private ?array $lastValid = null;

    public function __construct(private ResourceConnection $resource, private CacheInterface $cache,
        private RecordPublisherInterface $publisher, private LoggerInterface $logger)
    {
    }

    /** @return array<string, array{max_requests: int, window_seconds: int}> */
    public function snapshot(): array
    {
        if ($this->lastValid !== null) {
            return $this->lastValid;
        }
        try {
            $decoded = $this->loadSnapshot(self::CACHE_KEY);
            if ($decoded !== null) {
                return $this->lastValid = $decoded;
            }
        } catch (\Throwable $exception) {
            $this->warn('API firewall rate policy cache unavailable', $exception);
        }
        try {
            $db = $this->resource->getConnection();
            $rows = $db->fetchAll($db->select()->from($this->resource->getTableName(self::TABLE),
                ['scope', 'route_template', 'http_method', 'max_requests', 'window_seconds']));
            $snapshot = [];
            foreach ($rows as $row) {
                $key = $row['scope'] === 'global' ? 'global' : $row['route_template'] . '|'
                    . ($row['scope'] === 'endpoint' ? '*' : $row['http_method']);
                $snapshot[$key] = ['max_requests' => (int) $row['max_requests'],
                    'window_seconds' => (int) $row['window_seconds']];
            }
            if (!$this->validSnapshot($snapshot)) {
                throw new \UnexpectedValueException('Invalid stored rate policy');
            }
            $this->lastValid = $snapshot;
            try {
                $encoded = json_encode($snapshot, JSON_THROW_ON_ERROR);
                $this->cache->save($encoded, self::LAST_GOOD_KEY, [], 0);
                $this->cache->save($encoded, self::CACHE_KEY, [], 60);
            } catch (\Throwable $exception) {
                $this->warn('API firewall rate policy cache write failed', $exception);
            }
            return $snapshot;
        } catch (\Throwable $exception) {
            try {
                $this->logger->error('API firewall rate policy unavailable',
                    ['exception_class' => get_class($exception)]);
            } catch (\Throwable $ignored) {
                // The logger must not interrupt a request during a storage outage.
            }
            $this->reportFailure();
            try {
                $saved = $this->loadSnapshot(self::LAST_GOOD_KEY);
                if ($saved !== null) {
                    return $this->lastValid = $saved;
                }
            } catch (\Throwable $ignored) {
                // An unavailable cache leaves only the process-local snapshot.
            }
            return $this->lastValid ?? [];
        }
    }

    public function setRule(string $scope, ?string $template, ?string $method,
        ?int $maxRequests, ?int $windowSeconds, ?int $actorId = null): bool
    {
        if (!in_array($scope, ['global', 'endpoint', 'method'], true)
            || ($maxRequests === null) !== ($windowSeconds === null)
            || ($maxRequests !== null && ($maxRequests < 1 || $maxRequests > 100000))
            || ($windowSeconds !== null && ($windowSeconds < 1 || $windowSeconds > 86400))) {
            throw new \InvalidArgumentException('Invalid rate limit');
        }
        if ($scope === 'global') {
            if ($template !== null || $method !== null) {
                throw new \InvalidArgumentException('Invalid global rate scope');
            }
            $key = 'global';
        } else {
            if ($template === null || $template === '' || strlen($template) > 1024 || $template[0] !== '/'
                || strpbrk($template, "?#\\\r\n") !== false
                || ($scope === 'endpoint' && $method !== null)
                || ($scope === 'method' && ($method === null || !preg_match('/^[A-Z]+$/D', $method)))) {
                throw new \InvalidArgumentException('Invalid local rate scope');
            }
            $key = $template . '|' . ($scope === 'endpoint' ? '*' : $method);
        }
        $db = $this->resource->getConnection();
        if ($scope !== 'global') {
            $catalog = $this->resource->getTableName('mss_api_firewall_endpoint');
            $query = $db->select()->from($catalog, ['route_template'])->where('route_template = ?', $template)
                ->where('status = ?', 'present')->limit(1);
            if ($scope === 'method') {
                $query->where('http_method = ?', $method);
            }
            if ($db->fetchOne($query) !== $template) {
                throw new \InvalidArgumentException('Route is not present in catalog');
            }
        }
        $table = $this->resource->getTableName(self::TABLE);
        $hash = hash('sha256', $key);
        $old = $db->fetchRow($db->select()->from($table, ['max_requests', 'window_seconds'])
            ->where('policy_key = ?', $hash)->limit(1));
        if (($old === false && $maxRequests === null)
            || ($old !== false && $maxRequests !== null
                && (int) $old['max_requests'] === $maxRequests
                && (int) $old['window_seconds'] === $windowSeconds)) {
            return false;
        }
        if ($maxRequests === null) {
            $db->delete($table, ['policy_key = ?' => $hash]);
        } else {
            $db->insertOnDuplicate($table, ['policy_key' => $hash, 'scope' => $scope,
                'route_template' => $template, 'http_method' => $method,
                'max_requests' => $maxRequests, 'window_seconds' => $windowSeconds,
                'updated_at' => gmdate('Y-m-d H:i:s')],
                ['scope', 'route_template', 'http_method', 'max_requests', 'window_seconds', 'updated_at']);
        }
        $this->lastValid = null;
        $this->cache->remove(self::CACHE_KEY);
        // Refresh both cache entries while the edited policy is available in the database.
        $this->snapshot();
        try {
            $context = ['actor_type' => 'admin', 'metadata' => ['scope' => $scope,
                'enabled' => $maxRequests !== null]];
            if ($template !== null) {
                $context['request_path'] = $template;
            }
            if ($method !== null) {
                $context['request_method'] = $method;
            }
            if ($actorId !== null && $actorId > 0) {
                $context['actor_id'] = $actorId;
            }
            $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.rate.policy_changed',
                'REST rate policy changed', 'info', $context);
        } catch (\Throwable $exception) {
            $this->warn('API firewall rate policy publication failed', $exception);
        }
        return true;
    }

    public function invalidateTransactionalCache(): void
    {
        $this->lastValid = null;
        $this->cache->remove(self::CACHE_KEY);
        $this->cache->remove(self::LAST_GOOD_KEY);
    }

    private function validSnapshot($snapshot): bool
    {
        if (!is_array($snapshot)) {
            return false;
        }
        foreach ($snapshot as $key => $rule) {
            if (!is_string($key) || !is_array($rule)
                || !is_int($rule['max_requests'] ?? null) || !is_int($rule['window_seconds'] ?? null)
                || $rule['max_requests'] < 1 || $rule['max_requests'] > 100000
                || $rule['window_seconds'] < 1 || $rule['window_seconds'] > 86400) {
                return false;
            }
        }
        return true;
    }

    private function loadSnapshot(string $key): ?array
    {
        $cached = $this->cache->load($key);
        if (!is_string($cached) || $cached === '') {
            return null;
        }
        $decoded = json_decode($cached, true, 512, JSON_THROW_ON_ERROR);
        return $this->validSnapshot($decoded) ? $decoded : null;
    }

    private function warn(string $message, \Throwable $exception): void
    {
        try {
            $this->logger->warning($message, ['exception_class' => get_class($exception)]);
        } catch (\Throwable $ignored) {
            // An unavailable logger cannot affect policy evaluation or persistence.
        }
    }

    private function reportFailure(): void
    {
        try {
            $key = 'mss_api_firewall_rate_policy_failure';
            if (!$this->cache->load($key)) {
                $this->cache->save('1', $key, [], 3600);
                $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.rate.policy_unavailable',
                    'REST rate policy unavailable', 'warning', ['actor_type' => 'system']);
            }
        } catch (\Throwable $ignored) {
            // A policy storage failure does not grant or revoke Magento access.
        }
    }
}
