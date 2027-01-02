<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Learning;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;

class Recorder
{
    private const TABLE = 'mss_api_firewall_learning_hour';

    public function __construct(private ResourceConnection $resource)
    {
    }

    public function record(int $runId, RequestContext $context, string $outcome, int $now): void
    {
        if ($runId < 1 || !in_array($outcome, ['native_success', 'native_failure', 'would_block'], true)) {
            throw new \InvalidArgumentException('Invalid learning sample');
        }
        $protocol = $context->protocol() === 'graphql' ? 'graphql' : 'rest';
        $template = $this->safeTemplate($context->template());
        $method = in_array($context->method(), ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], true)
            ? $context->method() : '_other';
        $actors = [UserContextInterface::USER_TYPE_GUEST => 'guest',
            UserContextInterface::USER_TYPE_CUSTOMER => 'customer',
            UserContextInterface::USER_TYPE_ADMIN => 'admin',
            UserContextInterface::USER_TYPE_INTEGRATION => 'integration'];
        $actor = $actors[$context->actorType()] ?? 'unknown';
        $integrationId = $actor === 'integration' && $outcome !== 'native_failure'
            && $context->actorId() !== null && $context->actorId() > 0 ? $context->actorId() : 0;
        $hour = intdiv(max(0, $now), 3600) * 3600;
        $key = hash('sha256', implode('|', [$runId, $hour, $protocol, $template, $method,
            $actor, $integrationId, $outcome]));
        $db = $this->resource->getConnection();
        $table = $db->quoteIdentifier($this->resource->getTableName(self::TABLE));
        $db->query("INSERT INTO $table (sample_key, run_id, hour_start, protocol, route_template,
            http_method, actor_type, integration_id, outcome, request_count, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON DUPLICATE KEY UPDATE request_count = request_count + 1,
                first_seen_at = LEAST(first_seen_at, VALUES(first_seen_at)),
                last_seen_at = GREATEST(last_seen_at, VALUES(last_seen_at))",
            [$key, $runId, $hour, $protocol, $template, $method, $actor, $integrationId,
                $outcome, $now, $now]);
    }

    private function safeTemplate(string $template): string
    {
        return strlen($template) <= 1024 && (bool) preg_match('~^/[A-Za-z0-9_/:.\\-]+$~D', $template)
            && !str_contains($template, '..') && !str_contains($template, '//') ? $template : '_unknown';
    }
}
