<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Policy;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use Psr\Log\LoggerInterface;

class Repository
{
    private const TABLE = 'mss_api_firewall_endpoint_policy';
    private const CACHE_KEY = 'mss_api_firewall_policy_snapshot_v1';
    private const METHOD_TABLE = 'mss_api_firewall_method_policy';
    private const METHOD_CACHE_KEY = 'mss_api_firewall_method_snapshot_v1';
    private const GUEST_TABLE = 'mss_api_firewall_guest_exception';
    private const GUEST_CACHE_KEY = 'mss_api_firewall_guest_exception_v1';
    private ?array $lastValid = null;
    private ?array $lastMethodValid = null;
    private ?array $lastGuestValid = null;

    public function __construct(private ResourceConnection $resource, private CacheInterface $cache,
        private RecordPublisherInterface $publisher, private LoggerInterface $logger)
    {
    }

    /** @return array<string, bool> */
    public function snapshot(): array
    {
        if ($this->lastValid !== null) {
            return $this->lastValid;
        }
        try {
            $cached = $this->cache->load(self::CACHE_KEY);
            if (is_string($cached) && $cached !== '') {
                $decoded = json_decode($cached, true, 512, JSON_THROW_ON_ERROR);
                if ($this->validSnapshot($decoded)) {
                    return $this->lastValid = $decoded;
                }
            }
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall policy cache unavailable', ['exception_class' => get_class($exception)]);
        }
        try {
            $db = $this->resource->getConnection();
            $rows = $db->fetchAll($db->select()->from($this->resource->getTableName(self::TABLE),
                ['route_template', 'is_enabled']));
            $snapshot = [];
            foreach ($rows as $row) {
                $snapshot[$row['route_template']] = (bool) $row['is_enabled'];
            }
            $this->lastValid = $snapshot;
            try {
                $this->cache->save(json_encode($snapshot, JSON_THROW_ON_ERROR), self::CACHE_KEY, [], 60);
            } catch (\Throwable $exception) {
                $this->logger->warning('API firewall policy cache write failed', ['exception_class' => get_class($exception)]);
            }
            return $snapshot;
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall policy unavailable', ['exception_class' => get_class($exception)]);
            $this->reportFailure();
            return $this->lastValid ?? [];
        }
    }

    public function setEndpointEnabled(string $template, bool $enabled, ?int $actorId = null): bool
    {
        if ($template === '' || strlen($template) > 1024 || $template[0] !== '/' || strpbrk($template, "?#\\\r\n") !== false) {
            throw new \InvalidArgumentException('Invalid route template');
        }
        $db = $this->resource->getConnection();
        $catalog = $this->resource->getTableName('mss_api_firewall_endpoint');
        $table = $this->resource->getTableName(self::TABLE);
        $catalogTemplate = $db->fetchOne($db->select()->from($catalog, ['route_template'])
            ->where('route_template = ?', $template)->where('status = ?', 'present')->limit(1));
        if ($catalogTemplate !== $template) {
            throw new \InvalidArgumentException('Route template is not present in catalog');
        }
        $existing = $db->fetchOne($db->select()->from($table, ['is_enabled'])
            ->where('template_key = ?', hash('sha256', $template))->limit(1));
        if ($existing !== false && (bool) $existing === $enabled) {
            return false;
        }
        $db->insertOnDuplicate($table, ['template_key' => hash('sha256', $template), 'route_template' => $template,
            'is_enabled' => (int) $enabled, 'updated_at' => gmdate('Y-m-d H:i:s')],
            ['route_template', 'is_enabled', 'updated_at']);
        $this->lastValid = null;
        $cacheFailure = null;
        try {
            $this->cache->remove(self::CACHE_KEY);
        } catch (\Throwable $exception) {
            $cacheFailure = $exception;
            $this->logger->error('API firewall policy cache invalidation failed',
                ['exception_class' => get_class($exception)]);
        }
        try {
            $context = ['actor_type' => 'admin', 'request_path' => $template,
                'metadata' => ['enabled' => $enabled]];
            if ($actorId !== null && $actorId > 0) {
                $context['actor_id'] = $actorId;
            }
            $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.endpoint.policy_changed',
                'REST endpoint policy changed', 'info', $context);
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall policy event publication failed', ['exception_class' => get_class($exception)]);
        }
        if ($cacheFailure !== null) {
            throw new \RuntimeException('Policy saved, but cache invalidation failed', 0, $cacheFailure);
        }
        return true;
    }

    /** @return array<string, string> */
    public function methodSnapshot(): array
    {
        if ($this->lastMethodValid !== null) {
            return $this->lastMethodValid;
        }
        try {
            $cached = $this->cache->load(self::METHOD_CACHE_KEY);
            if (is_string($cached) && $cached !== '') {
                $decoded = json_decode($cached, true, 512, JSON_THROW_ON_ERROR);
                if (is_array($decoded) && $this->validMethodSnapshot($decoded)) {
                    return $this->lastMethodValid = $decoded;
                }
            }
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall method policy cache unavailable',
                ['exception_class' => get_class($exception)]);
        }
        try {
            $db = $this->resource->getConnection();
            $rows = $db->fetchAll($db->select()->from($this->resource->getTableName(self::METHOD_TABLE),
                ['route_template', 'http_method', 'policy_state']));
            $snapshot = [];
            foreach ($rows as $row) {
                if (in_array($row['policy_state'], ['allow', 'deny'], true)) {
                    $snapshot[$row['route_template'] . '|' . $row['http_method']] = $row['policy_state'];
                }
            }
            $this->lastMethodValid = $snapshot;
            try {
                $this->cache->save(json_encode($snapshot, JSON_THROW_ON_ERROR), self::METHOD_CACHE_KEY, [], 60);
            } catch (\Throwable $exception) {
                $this->logger->warning('API firewall method policy cache write failed',
                    ['exception_class' => get_class($exception)]);
            }
            return $snapshot;
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall method policy unavailable',
                ['exception_class' => get_class($exception)]);
            $this->reportFailure();
            return $this->lastMethodValid ?? [];
        }
    }

    public function setMethodPolicy(string $template, string $method, string $state, ?int $actorId = null): bool
    {
        if ($template === '' || strlen($template) > 1024 || $template[0] !== '/'
            || strpbrk($template, "?#\\\r\n") !== false
            || !preg_match('/^[A-Z]+$/D', $method) || !in_array($state, ['inherit', 'allow', 'deny'], true)) {
            throw new \InvalidArgumentException('Invalid method policy');
        }
        $db = $this->resource->getConnection();
        $catalog = $this->resource->getTableName('mss_api_firewall_endpoint');
        $table = $this->resource->getTableName(self::METHOD_TABLE);
        $catalogRow = $db->fetchRow($db->select()->from($catalog, ['route_template', 'http_method'])
            ->where('route_template = ?', $template)->where('http_method = ?', $method)
            ->where('status = ?', 'present')->limit(1));
        if (!$catalogRow || $catalogRow['route_template'] !== $template || $catalogRow['http_method'] !== $method) {
            throw new \InvalidArgumentException('Method is not present in catalog');
        }
        $key = hash('sha256', $template . '|' . $method);
        $existing = $db->fetchOne($db->select()->from($table, ['policy_state'])
            ->where('method_key = ?', $key)->limit(1));
        if (($existing === false && $state === 'inherit') || $existing === $state) {
            return false;
        }
        if ($state === 'inherit') {
            $db->delete($table, ['method_key = ?' => $key]);
        } else {
            $db->insertOnDuplicate($table, ['method_key' => $key, 'route_template' => $template,
                'http_method' => $method, 'policy_state' => $state, 'updated_at' => gmdate('Y-m-d H:i:s')],
                ['route_template', 'http_method', 'policy_state', 'updated_at']);
        }
        $this->lastMethodValid = null;
        $cacheFailure = null;
        try {
            $this->cache->remove(self::METHOD_CACHE_KEY);
        } catch (\Throwable $exception) {
            $cacheFailure = $exception;
            $this->logger->error('API firewall method policy cache invalidation failed',
                ['exception_class' => get_class($exception)]);
        }
        try {
            $context = ['actor_type' => 'admin', 'request_path' => $template, 'request_method' => $method,
                'metadata' => ['state' => $state]];
            if ($actorId !== null && $actorId > 0) {
                $context['actor_id'] = $actorId;
            }
            $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.method.policy_changed',
                'REST method policy changed', 'info', $context);
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall method policy event publication failed',
                ['exception_class' => get_class($exception)]);
        }
        if ($cacheFailure !== null) {
            throw new \RuntimeException('Method policy saved, but cache invalidation failed', 0, $cacheFailure);
        }
        return true;
    }

    /** @return array<string, bool> */
    public function guestExceptionSnapshot(): array
    {
        if ($this->lastGuestValid !== null) {
            return $this->lastGuestValid;
        }
        try {
            $cached = $this->cache->load(self::GUEST_CACHE_KEY);
            if (is_string($cached) && $cached !== '') {
                $decoded = json_decode($cached, true, 512, JSON_THROW_ON_ERROR);
                if ($this->validSnapshot($decoded)) {
                    return $this->lastGuestValid = $decoded;
                }
            }
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall guest exception cache unavailable',
                ['exception_class' => get_class($exception)]);
        }
        try {
            $db = $this->resource->getConnection();
            $rows = $db->fetchAll($db->select()->from($this->resource->getTableName(self::GUEST_TABLE),
                ['route_template', 'http_method']));
            $snapshot = [];
            foreach ($rows as $row) {
                $snapshot[$row['route_template'] . '|' . $row['http_method']] = true;
            }
            $this->lastGuestValid = $snapshot;
            try {
                $this->cache->save(json_encode($snapshot, JSON_THROW_ON_ERROR), self::GUEST_CACHE_KEY, [], 60);
            } catch (\Throwable $exception) {
                $this->logger->warning('API firewall guest exception cache write failed',
                    ['exception_class' => get_class($exception)]);
            }
            return $snapshot;
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall guest exceptions unavailable',
                ['exception_class' => get_class($exception)]);
            $this->reportFailure();
            return $this->lastGuestValid ?? [];
        }
    }

    public function setGuestException(string $template, string $method, bool $excepted, ?int $actorId = null): bool
    {
        if ($template === '' || strlen($template) > 1024 || $template[0] !== '/'
            || strpbrk($template, "?#\\\r\n") !== false
            || ($method !== '*' && !preg_match('/^[A-Z]+$/D', $method))) {
            throw new \InvalidArgumentException('Invalid guest exception');
        }
        $db = $this->resource->getConnection();
        $catalog = $this->resource->getTableName('mss_api_firewall_endpoint');
        $query = $db->select()->from($catalog, ['route_template'])->where('route_template = ?', $template)
            ->where('access_type = ?', 'anonymous')->where('status = ?', 'present')->limit(1);
        if ($method !== '*') {
            $query->where('http_method = ?', $method);
        }
        if ($db->fetchOne($query) !== $template) {
            throw new \InvalidArgumentException('Anonymous route is not present in catalog');
        }
        $table = $this->resource->getTableName(self::GUEST_TABLE);
        $key = hash('sha256', $template . '|' . $method);
        $exists = $db->fetchOne($db->select()->from($table, ['exception_key'])
            ->where('exception_key = ?', $key)->limit(1)) !== false;
        if ($exists === $excepted) {
            return false;
        }
        if ($excepted) {
            $db->insert($table, ['exception_key' => $key, 'route_template' => $template,
                'http_method' => $method, 'updated_at' => gmdate('Y-m-d H:i:s')]);
        } else {
            $db->delete($table, ['exception_key = ?' => $key]);
        }
        $this->lastGuestValid = null;
        $this->cache->remove(self::GUEST_CACHE_KEY);
        try {
            $context = ['actor_type' => 'admin', 'request_path' => $template,
                'metadata' => ['method' => $method, 'excepted' => $excepted]];
            if ($actorId !== null && $actorId > 0) {
                $context['actor_id'] = $actorId;
            }
            $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.guest.policy_changed',
                'REST guest exception changed', 'info', $context);
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall guest event publication failed',
                ['exception_class' => get_class($exception)]);
        }
        return true;
    }

    private function validMethodSnapshot(array $snapshot): bool
    {
        foreach ($snapshot as $key => $state) {
            if (!is_string($key) || !is_string($state) || !in_array($state, ['allow', 'deny'], true)) {
                return false;
            }
        }
        return true;
    }

    private function validSnapshot($value): bool
    {
        if (!is_array($value)) {
            return false;
        }
        foreach ($value as $key => $enabled) {
            if (!is_string($key) || !is_bool($enabled)) {
                return false;
            }
        }
        return true;
    }

    private function reportFailure(): void
    {
        try {
            $key = 'mss_api_firewall_policy_failure';
            if (!$this->cache->load($key)) {
                $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.policy.unavailable',
                    'API firewall policy snapshot unavailable', 'warning', ['actor_type' => 'system']);
                $this->cache->save('1', $key, [], 3600);
            }
        } catch (\Throwable $ignored) {
            // Logging and cache failures never turn an MSS allow decision into a Magento denial.
        }
    }
}
