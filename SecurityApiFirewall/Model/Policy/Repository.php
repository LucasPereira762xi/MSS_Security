<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Policy;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use Psr\Log\LoggerInterface;
use MSS\SecurityApiFirewall\Model\Ip\Networks;
use MSS\SecurityApiFirewall\Model\Integration\Directory;

class Repository
{
    private const TABLE = 'mss_api_firewall_endpoint_policy';
    private const CACHE_KEY = 'mss_api_firewall_policy_snapshot_v1';
    private const METHOD_TABLE = 'mss_api_firewall_method_policy';
    private const METHOD_CACHE_KEY = 'mss_api_firewall_method_snapshot_v1';
    private const GUEST_TABLE = 'mss_api_firewall_guest_exception';
    private const GUEST_CACHE_KEY = 'mss_api_firewall_guest_exception_v1';
    private const IP_TABLE = 'mss_api_firewall_ip_policy';
    private const IP_CACHE_KEY = 'mss_api_firewall_ip_snapshot_v1';
    private const INTEGRATION_TABLE = 'mss_api_firewall_integration_policy';
    private const INTEGRATION_CACHE_KEY = 'mss_api_firewall_integration_snapshot_v1';
    private ?array $lastValid = null;
    private ?array $lastMethodValid = null;
    private ?array $lastGuestValid = null;
    private ?array $lastIpValid = null;
    private ?array $lastIntegrationValid = null;

    /** @return array<string, array{mode: string, ids: int[], integration_only: bool}> */
    public function integrationSnapshot(): array
    {
        if ($this->lastIntegrationValid !== null) {
            return $this->lastIntegrationValid;
        }
        try {
            $cached = $this->cache->load(self::INTEGRATION_CACHE_KEY);
            if (is_string($cached) && $cached !== '') {
                $decoded = json_decode($cached, true, 512, JSON_THROW_ON_ERROR);
                if ($this->validIntegrationSnapshot($decoded)) {
                    return $this->lastIntegrationValid = $decoded;
                }
            }
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall integration policy cache unavailable',
                ['exception_class' => get_class($exception)]);
        }
        try {
            $db = $this->resource->getConnection();
            $rows = $db->fetchAll($db->select()->from($this->resource->getTableName(self::INTEGRATION_TABLE),
                ['scope', 'route_template', 'http_method', 'mode', 'integration_ids', 'integration_only']));
            $snapshot = [];
            foreach ($rows as $row) {
                $key = $row['route_template'] . '|'
                    . ($row['scope'] === 'endpoint' ? '*' : $row['http_method']);
                $snapshot[$key] = [
                    'mode' => $row['mode'],
                    'ids' => json_decode($row['integration_ids'], true, 512, JSON_THROW_ON_ERROR),
                    'integration_only' => (bool) $row['integration_only'],
                ];
            }
            if (!$this->validIntegrationSnapshot($snapshot)) {
                throw new \UnexpectedValueException('Invalid stored integration policy');
            }
            $this->lastIntegrationValid = $snapshot;
            try {
                $this->cache->save(json_encode($snapshot, JSON_THROW_ON_ERROR),
                    self::INTEGRATION_CACHE_KEY, [], 60);
            } catch (\Throwable $exception) {
                $this->logger->warning('API firewall integration policy cache write failed',
                    ['exception_class' => get_class($exception)]);
            }
            return $snapshot;
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall integration policy unavailable',
                ['exception_class' => get_class($exception)]);
            $this->reportFailure();
            return $this->lastIntegrationValid ?? [];
        }
    }

    public function isActiveIntegration(int $id): bool
    {
        if ($this->directory === null) {
            return false;
        }
        try {
            return $this->directory->isActive($id);
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall integration status unavailable',
                ['exception_class' => get_class($exception)]);
            return false;
        }
    }

    public function __construct(private ResourceConnection $resource, private CacheInterface $cache,
        private RecordPublisherInterface $publisher, private LoggerInterface $logger,
        private ?Directory $directory = null)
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

    /** @return array<string, string[]> Active allowlists keyed by global, template|*, or template|method. */
    public function ipSnapshot(): array
    {
        if ($this->lastIpValid !== null) {
            return $this->lastIpValid;
        }
        try {
            $cached = $this->cache->load(self::IP_CACHE_KEY);
            if (is_string($cached) && $cached !== '') {
                $decoded = json_decode($cached, true, 512, JSON_THROW_ON_ERROR);
                if ($this->validIpSnapshot($decoded)) {
                    return $this->lastIpValid = $decoded;
                }
            }
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall IP policy cache unavailable',
                ['exception_class' => get_class($exception)]);
        }
        try {
            $db = $this->resource->getConnection();
            $rows = $db->fetchAll($db->select()->from($this->resource->getTableName(self::IP_TABLE),
                ['scope', 'route_template', 'http_method', 'network_list']));
            $snapshot = [];
            foreach ($rows as $row) {
                $key = $row['scope'] === 'global' ? 'global' :
                    $row['route_template'] . '|' . ($row['scope'] === 'endpoint' ? '*' : $row['http_method']);
                $networks = json_decode($row['network_list'], true, 512, JSON_THROW_ON_ERROR);
                if (!is_array($networks) || !$this->validIpSnapshot([$key => $networks])) {
                    throw new \UnexpectedValueException('Invalid stored IP policy');
                }
                $snapshot[$key] = $networks;
            }
            $this->lastIpValid = $snapshot;
            try {
                $this->cache->save(json_encode($snapshot, JSON_THROW_ON_ERROR), self::IP_CACHE_KEY, [], 60);
            } catch (\Throwable $exception) {
                $this->logger->warning('API firewall IP policy cache write failed',
                    ['exception_class' => get_class($exception)]);
            }
            return $snapshot;
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall IP policy unavailable',
                ['exception_class' => get_class($exception)]);
            $this->reportFailure();
            return $this->lastIpValid ?? [];
        }
    }

    public function setIpPolicy(string $scope, ?string $template, ?string $method,
        string $mode, string $networkInput, ?int $actorId = null): bool
    {
        if (!in_array($scope, ['global', 'endpoint', 'method'], true)
            || !in_array($mode, ['any', 'allowlist'], true)) {
            throw new \InvalidArgumentException('Invalid IP policy');
        }
        $networks = $mode === 'allowlist' ? Networks::parse($networkInput) : [];
        if ($scope === 'global') {
            if ($template !== null || $method !== null) {
                throw new \InvalidArgumentException('Invalid global IP policy');
            }
            $key = 'global';
        } else {
            if ($template === null || $template === '' || strlen($template) > 1024 || $template[0] !== '/'
                || strpbrk($template, "?#\\\r\n") !== false
                || ($scope === 'method' && ($method === null || !preg_match('/^[A-Z]+$/D', $method)))
                || ($scope === 'endpoint' && $method !== null)) {
                throw new \InvalidArgumentException('Invalid local IP policy');
            }
            $key = $template . '|' . ($scope === 'endpoint' ? '*' : $method);
        }
        $db = $this->resource->getConnection();
        if ($scope !== 'global') {
            $catalog = $this->resource->getTableName('mss_api_firewall_endpoint');
            $query = $db->select()->from($catalog, ['route_template'])
                ->where('route_template = ?', $template)->where('status = ?', 'present')->limit(1);
            if ($scope === 'method') {
                $query->where('http_method = ?', $method);
            }
            if ($db->fetchOne($query) !== $template) {
                throw new \InvalidArgumentException('Route is not present in catalog');
            }
        }
        $table = $this->resource->getTableName(self::IP_TABLE);
        $hash = hash('sha256', $key);
        $stored = $db->fetchOne($db->select()->from($table, ['network_list'])
            ->where('policy_key = ?', $hash)->limit(1));
        $encoded = json_encode($networks, JSON_THROW_ON_ERROR);
        if (($stored === false && $mode === 'any') || $stored === $encoded) {
            return false;
        }
        if ($mode === 'any') {
            $db->delete($table, ['policy_key = ?' => $hash]);
        } else {
            $db->insertOnDuplicate($table, [
                'policy_key' => $hash, 'scope' => $scope, 'route_template' => $template,
                'http_method' => $method, 'network_list' => $encoded, 'updated_at' => gmdate('Y-m-d H:i:s'),
            ], ['scope', 'route_template', 'http_method', 'network_list', 'updated_at']);
        }
        $this->lastIpValid = null;
        $cacheFailure = null;
        try {
            $this->cache->remove(self::IP_CACHE_KEY);
        } catch (\Throwable $exception) {
            $cacheFailure = $exception;
            $this->logger->error('API firewall IP policy cache invalidation failed',
                ['exception_class' => get_class($exception)]);
        }
        try {
            $context = ['actor_type' => 'admin', 'metadata' => [
                'scope' => $scope, 'mode' => $mode, 'network_count' => count($networks),
            ]];
            if ($template !== null) {
                $context['request_path'] = $template;
            }
            if ($method !== null) {
                $context['request_method'] = $method;
            }
            if ($actorId !== null && $actorId > 0) {
                $context['actor_id'] = $actorId;
            }
            $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.ip.policy_changed',
                'REST IP policy changed', 'info', $context);
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall IP policy event publication failed',
                ['exception_class' => get_class($exception)]);
        }
        if ($cacheFailure !== null) {
            throw new \RuntimeException('IP policy saved, but cache invalidation failed', 0, $cacheFailure);
        }
        return true;
    }

    /** Preview configured allowlists for a literal client IP; does not evaluate proxy headers or mutate rules. */
    public function testIp(string $ip, ?string $template = null, ?string $method = null): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false
            || ($method !== null && $template === null)) {
            throw new \InvalidArgumentException('Enter a single valid IP address');
        }
        $ip = inet_ntop(inet_pton($ip));
        $policies = $this->ipSnapshot();
        $keys = ['global'];
        if ($template !== null) {
            $keys[] = $template . '|*';
            if ($method !== null) {
                $keys[] = $template . '|' . $method;
            }
        }
        foreach ($keys as $key) {
            if (isset($policies[$key]) && !Networks::contains($policies[$key], $ip)) {
                return false;
            }
        }
        return true;
    }

    /** @param int[] $ids */
    public function setIntegrationPolicy(string $scope, string $template, ?string $method,
        string $mode, array $ids, bool $integrationOnly, ?int $actorId = null): bool
    {
        if (!in_array($scope, ['endpoint', 'method'], true)
            || !in_array($mode, ['any', 'allowlist'], true)
            || $template === '' || strlen($template) > 1024 || $template[0] !== '/'
            || strpbrk($template, "?#\\\r\n") !== false
            || ($scope === 'endpoint' && $method !== null)
            || ($scope === 'method' && ($method === null || !preg_match('/^[A-Z]+$/D', $method)))) {
            throw new \InvalidArgumentException('Invalid integration policy');
        }
        if (count($ids) > 64 || ($mode === 'allowlist' && $ids === [])
            || ($mode === 'any' && $ids !== [])
            || array_values(array_unique($ids)) !== $ids) {
            throw new \InvalidArgumentException('Invalid integration IDs');
        }
        foreach ($ids as $id) {
            if (!is_int($id) || $id <= 0 || !$this->isActiveIntegration($id)) {
                throw new \InvalidArgumentException('Integration is not active');
            }
        }
        $db = $this->resource->getConnection();
        $catalog = $this->resource->getTableName('mss_api_firewall_endpoint');
        $query = $db->select()->from($catalog, ['route_template'])
            ->where('route_template = ?', $template)->where('status = ?', 'present')->limit(1);
        if ($scope === 'method') {
            $query->where('http_method = ?', $method);
        }
        if ($db->fetchOne($query) !== $template) {
            throw new \InvalidArgumentException('Route is not present in catalog');
        }
        $key = $template . '|' . ($scope === 'endpoint' ? '*' : $method);
        $table = $this->resource->getTableName(self::INTEGRATION_TABLE);
        $hash = hash('sha256', $key);
        $existing = $db->fetchRow($db->select()->from($table, ['mode', 'integration_ids', 'integration_only'])
            ->where('policy_key = ?', $hash)->limit(1));
        $encoded = json_encode($ids, JSON_THROW_ON_ERROR);
        $remove = $mode === 'any' && !$integrationOnly;
        if (($existing === false && $remove)
            || ($existing !== false && $existing['mode'] === $mode
                && $existing['integration_ids'] === $encoded
                && (bool) $existing['integration_only'] === $integrationOnly)) {
            return false;
        }
        if ($remove) {
            $db->delete($table, ['policy_key = ?' => $hash]);
        } else {
            $db->insertOnDuplicate($table, [
                'policy_key' => $hash, 'scope' => $scope, 'route_template' => $template,
                'http_method' => $method, 'mode' => $mode, 'integration_ids' => $encoded,
                'integration_only' => (int) $integrationOnly, 'updated_at' => gmdate('Y-m-d H:i:s'),
            ], ['scope', 'route_template', 'http_method', 'mode', 'integration_ids',
                'integration_only', 'updated_at']);
        }
        $this->lastIntegrationValid = null;
        $cacheFailure = null;
        try {
            $this->cache->remove(self::INTEGRATION_CACHE_KEY);
        } catch (\Throwable $exception) {
            $cacheFailure = $exception;
            $this->logger->error('API firewall integration policy cache invalidation failed',
                ['exception_class' => get_class($exception)]);
        }
        try {
            $context = ['actor_type' => 'admin', 'request_path' => $template,
                'metadata' => ['scope' => $scope, 'mode' => $mode, 'integration_count' => count($ids),
                    'integration_only' => $integrationOnly]];
            if ($method !== null) {
                $context['request_method'] = $method;
            }
            if ($actorId !== null && $actorId > 0) {
                $context['actor_id'] = $actorId;
            }
            $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.integration.policy_changed',
                'REST integration policy changed', 'info', $context);
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall integration policy event publication failed',
                ['exception_class' => get_class($exception)]);
        }
        if ($cacheFailure !== null) {
            throw new \RuntimeException('Integration policy saved, but cache invalidation failed', 0, $cacheFailure);
        }
        return true;
    }

    private function validIntegrationSnapshot($snapshot): bool
    {
        if (!is_array($snapshot)) {
            return false;
        }
        foreach ($snapshot as $key => $rule) {
            if (!is_string($key) || !is_array($rule)
                || !in_array($rule['mode'] ?? null, ['any', 'allowlist'], true)
                || !is_array($rule['ids'] ?? null)
                || !is_bool($rule['integration_only'] ?? null)) {
                return false;
            }
            $ids = $rule['ids'];
            if (count($ids) > 64 || ($rule['mode'] === 'allowlist' && $ids === [])
                || ($rule['mode'] === 'any' && $ids !== [])
                || array_values(array_unique($ids)) !== $ids) {
                return false;
            }
            foreach ($ids as $id) {
                if (!is_int($id) || $id <= 0) {
                    return false;
                }
            }
        }
        return true;
    }

    private function validIpSnapshot($snapshot): bool
    {
        if (!is_array($snapshot)) {
            return false;
        }
        foreach ($snapshot as $key => $networks) {
            if (!is_string($key) || !is_array($networks) || $networks === []) {
                return false;
            }
            foreach ($networks as $network) {
                if (!is_string($network)) {
                    return false;
                }
            }
            try {
                if (Networks::parse(implode("\n", $networks)) !== $networks) {
                    return false;
                }
            } catch (\InvalidArgumentException $exception) {
                return false;
            }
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
