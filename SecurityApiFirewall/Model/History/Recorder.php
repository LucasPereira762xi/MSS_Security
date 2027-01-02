<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\History;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Store\Model\StoreManagerInterface;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use Psr\Log\LoggerInterface;

class Recorder
{
    private const HISTORY = 'mss_api_firewall_blocked_request';
    private const HOUR = 'mss_api_firewall_blocked_hour';

    public function __construct(private ResourceConnection $resource, private Settings $settings,
        private Clock $clock, private RecordPublisherInterface $publisher, private CacheInterface $cache,
        private LoggerInterface $logger, private ?StoreManagerInterface $storeManager = null)
    {
    }

    public function record(RequestContext $context, Decision $decision, ?int $parentEventId): void
    {
        if ($decision->isAllowed()) {
            return;
        }
        $now = $this->clock->now();
        $hour = intdiv(max(0, $now), 3600) * 3600;
        $db = $this->resource->getConnection();
        $hourTable = $this->resource->getTableName(self::HOUR);
        $historyTable = $this->resource->getTableName(self::HISTORY);
        $dropped = false;
        $inTransaction = false;
        try {
            $db->beginTransaction();
            $inTransaction = true;
            $db->query('INSERT IGNORE INTO ' . $db->quoteIdentifier($hourTable)
                . ' (hour_start, recorded_count, dropped_count) VALUES (?, 0, 0)', [$hour]);
            $counts = $db->fetchRow('SELECT recorded_count, dropped_count FROM '
                . $db->quoteIdentifier($hourTable) . ' WHERE hour_start = ? FOR UPDATE', [$hour]);
            if ((int) $counts['recorded_count'] >= $this->settings->historyLimitPerHour()) {
                $db->update($hourTable, ['dropped_count' => new \Zend_Db_Expr('dropped_count + 1')],
                    ['hour_start = ?' => $hour]);
                $dropped = (int) $counts['dropped_count'] === 0;
            } else {
                $template = $this->safeTemplate($context->template());
                $method = $this->safeMethod($context->method());
                [$actorType, $actorId] = $this->actor($context);
                $db->insert($historyTable, [
                    'created_at' => gmdate('Y-m-d H:i:s', $now),
                    'protocol' => in_array($context->protocol(), ['rest', 'graphql'], true)
                        ? $context->protocol() : '_unknown',
                    'route_template' => $template,
                    'http_method' => $method,
                    'store_id' => $this->storeId(),
                    'actor_type' => $actorType,
                    'actor_id' => $actorId,
                    'ip_address' => $this->safeIp($context->peerIp()),
                    'reason' => $this->safeReason($decision->reason()),
                    'rule_key' => hash('sha256', $this->safeReason($decision->reason()) . '|' . $template . '|' . $method),
                    'http_status' => $decision->httpStatus(),
                    'correlation_id' => bin2hex(random_bytes(16)),
                    'parent_event_id' => $parentEventId !== null && $parentEventId > 0 ? $parentEventId : null,
                ]);
                $db->update($hourTable, ['recorded_count' => new \Zend_Db_Expr('recorded_count + 1')],
                    ['hour_start = ?' => $hour]);
            }
            $db->commit();
            $inTransaction = false;
        } catch (\Throwable $exception) {
            if ($inTransaction) {
                try {
                    $db->rollBack();
                } catch (\Throwable $ignored) {
                }
            }
            $this->alert('api.telemetry.degraded', 'API firewall blocked history unavailable', $hour);
            $this->logger->warning('API firewall blocked-history storage failed',
                ['exception_class' => get_class($exception)]);
            return;
        }
        if ($dropped) {
            $this->alert('api.attack.threshold_reached', 'API firewall blocked-history detail cap reached', $hour);
        }
    }

    public function purge(string $before, int $limit = 1000): int
    {
        $db = $this->resource->getConnection();
        $history = $db->quoteIdentifier($this->resource->getTableName(self::HISTORY));
        $hour = $db->quoteIdentifier($this->resource->getTableName(self::HOUR));
        $limit = max(1, min($limit, 1000));
        $removed = $db->query("DELETE FROM $history WHERE created_at < ? ORDER BY created_at, entity_id LIMIT $limit",
            [$before])->rowCount();
        $cutoffHour = intdiv((int) (strtotime($before . ' UTC') ?: 0), 3600) * 3600;
        $db->query("DELETE FROM $hour WHERE hour_start < ? ORDER BY hour_start LIMIT $limit", [$cutoffHour]);
        return $removed;
    }

    private function alert(string $code, string $message, int $hour): void
    {
        $key = 'mss_api_history_alert_' . hash('sha256', $code . '|' . $hour);
        try {
            if ($this->cache->load($key)) {
                return;
            }
            $this->cache->save('1', $key, [], 3600);
            $eventId = $this->publisher->publishEvent('MSS_SecurityApiFirewall', $code,
                $message, 'warning', ['metadata' => ['hour_start' => $hour]]);
            $this->publisher->publishNotification('MSS_SecurityApiFirewall', $message, $message, 'warning',
                ['code' => $code, 'event_id' => $eventId, 'deduplication_key' => $key]);
        } catch (\Throwable $ignored) {
            // An unavailable notification sink never changes enforcement.
        }
    }

    private function safeTemplate(string $template): string
    {
        return strlen($template) <= 1024 && preg_match('~^/[A-Za-z0-9_/:.\\-]+$~D', $template)
            && !str_contains($template, '..') && !str_contains($template, '//') ? $template : '_unknown';
    }

    private function safeMethod(string $method): string
    {
        return in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], true) ? $method : '_other';
    }

    private function safeReason(string $reason): string
    {
        return in_array($reason, ['endpoint_disabled', 'method_disabled', 'guest_denied',
            'ip_not_allowed', 'integration_denied', 'rate_limit_exceeded',
            'graphql_transport_disabled', 'graphql_introspection_disabled', 'graphql_depth_exceeded',
            'graphql_nodes_exceeded', 'graphql_field_disabled', 'graphql_guest_denied',
            'graphql_ip_not_allowed', 'graphql_integration_denied', 'graphql_query_too_large',
            'graphql_batch_unsupported', 'graphql_invalid_operation'], true) ? $reason : 'other_mss_deny';
    }

    private function safeIp(?string $ip): ?string
    {
        return $ip !== null && filter_var($ip, FILTER_VALIDATE_IP) ? inet_ntop(inet_pton($ip)) : null;
    }

    private function actor(RequestContext $context): array
    {
        $map = [UserContextInterface::USER_TYPE_ADMIN => 'admin',
            UserContextInterface::USER_TYPE_CUSTOMER => 'customer',
            UserContextInterface::USER_TYPE_INTEGRATION => 'integration'];
        $type = $map[$context->actorType()] ?? 'guest';
        $id = $context->actorId();
        return [$type, $type !== 'guest' && $id !== null && $id > 0 ? $id : null];
    }

    private function storeId(): ?int
    {
        try {
            return $this->storeManager === null ? null : (int) $this->storeManager->getStore()->getId();
        } catch (\Throwable $ignored) {
            return null;
        }
    }
}
