<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\RateLimit;

use Magento\Framework\App\CacheInterface;
use Magento\Authorization\Model\UserContextInterface;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\Ip\ClientIpResolver;
use MSS\SecurityApiFirewall\Model\Ip\Networks;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\Settings;
use Psr\Log\LoggerInterface;

class Limiter
{
    public function __construct(private RuleRepository $rules, private Counter $counter,
        private Clock $clock, private Settings $settings, private CacheInterface $cache,
        private RecordPublisherInterface $publisher, private LoggerInterface $logger)
    {
    }

    public function evaluate(RequestContext $context, bool $observe = false): ?Decision
    {
        $rules = $this->rules->snapshot();
        $keys = ['global', $context->template() . '|*', $context->template() . '|' . $context->method()];
        return $this->evaluateRules($context, $rules, $keys, $observe);
    }

    /** Evaluate a supplied set of rule keys once each; GraphQL uses normalized root-field keys. */
    public function evaluateRules(RequestContext $context, array $rules, array $keys, bool $observe = false): ?Decision
    {
        $keys = array_values(array_unique($keys));
        if (!array_intersect($keys, array_keys($rules))) {
            return null;
        }
        $actor = $this->actorKey($context);
        if ($actor === null) {
            $this->reportFailure('unresolved_actor');
            return null;
        }
        $now = $this->clock->now();
        foreach ($keys as $key) {
            if (!isset($rules[$key])) {
                continue;
            }
            $rule = $rules[$key];
            $window = $rule['window_seconds'];
            $start = intdiv($now, $window) * $window;
            $reset = $start + $window;
            try {
                $count = $this->counter->increment(hash('sha256', ($observe ? 'observe' : 'enforce') . '|'
                    . $key . '|' . $actor . '|' . $window . '|' . $start),
                    $start, $reset);
            } catch (\Throwable $exception) {
                $this->reportFailure(get_class($exception));
                return null;
            }
            if ($count > $rule['max_requests']) {
                return new Decision(false, 'rate_limit_exceeded', 429, max(1, $reset - $now));
            }
        }
        return null;
    }

    private function actorKey(RequestContext $context): ?string
    {
        $type = $context->actorType();
        $id = $context->actorId();
        if (in_array($type, [UserContextInterface::USER_TYPE_ADMIN,
            UserContextInterface::USER_TYPE_CUSTOMER,
            UserContextInterface::USER_TYPE_INTEGRATION], true) && $id !== null && $id > 0) {
            return 'actor:' . $type . ':' . $id;
        }
        try {
            $proxyConfig = $this->settings->trustedProxyNetworks();
            $proxies = trim($proxyConfig) === '' ? [] : Networks::parse($proxyConfig);
            $ip = ClientIpResolver::resolve($context->peerIp(), $context->forwardedFor(), $proxies);
            return $ip === null ? null : 'guest:' . $ip;
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }

    private function reportFailure(string $reason): void
    {
        try {
            $key = 'mss_api_firewall_rate_failure';
            if (!$this->cache->load($key)) {
                $this->cache->save('1', $key, [], 3600);
                $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.rate_limit.unavailable',
                    'REST rate limiting unavailable', 'warning', ['actor_type' => 'system']);
                $this->logger->warning('API firewall rate limiter unavailable', ['reason' => $reason]);
            }
        } catch (\Throwable $ignored) {
            // Availability of the warning channel never changes a prior policy decision.
        }
    }
}
