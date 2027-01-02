<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\GraphQl;

use Magento\Authorization\Model\UserContextInterface;
use MSS\SecurityApiFirewall\Model\Ip\ClientIpResolver;
use MSS\SecurityApiFirewall\Model\Ip\Networks;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\Repository as RestRepository;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Limiter;
use MSS\SecurityApiFirewall\Model\Settings;

class Guard
{
    public function __construct(private Settings $settings, private PolicyRepository $policies,
        private RestRepository $restPolicies, private Limiter $limiter)
    {
    }

    /** @return array{Decision, RequestContext} */
    public function evaluate(array $inspection, RequestContext $base, bool $simulate = false): array
    {
        if (!$this->settings->isGraphQlEnabled() && !$simulate) {
            return [new Decision(true, 'graphql_disabled', 0), $base];
        }
        if ($this->settings->isGraphQlTransportDenied()) {
            return [new Decision(false, 'graphql_transport_disabled', 403), $base];
        }
        if (($inspection['introspection'] ?? false) && $this->settings->isGraphQlIntrospectionDenied()) {
            return [new Decision(false, 'graphql_introspection_disabled', 403),
                $this->at($base, '/graphql/__introspection')];
        }
        foreach (['depth' => $this->settings->graphQlMaxDepth(), 'nodes' => $this->settings->graphQlMaxNodes()] as $name => $limit) {
            if ($limit > 0 && ($inspection[$name] ?? 0) > $limit) {
                return [new Decision(false, 'graphql_' . $name . '_exceeded', 403), $base];
            }
        }
        if ($base->isGuestActor() && $this->settings->isGraphQlGuestDenied()) {
            return [new Decision(false, 'graphql_guest_denied', 403), $base];
        }
        $policies = $this->policies->snapshot();
        $fields = array_values(array_unique($inspection['fields'] ?? []));
        $rateRules = [];
        $globalRate = $this->settings->graphQlGlobalRate();
        if ($globalRate !== []) {
            $rateRules['graphql:global'] = $globalRate;
        }
        foreach ($fields as $field) {
            if (!PolicyRepository::validField($field)) {
                continue;
            }
            $context = $this->at($base, '/graphql/' . $field);
            $rule = $policies[$field] ?? [];
            if (($rule['is_enabled'] ?? true) === false) {
                return [new Decision(false, 'graphql_field_disabled', 403), $context];
            }
            if ($base->isGuestActor() && ($rule['deny_guest'] ?? false)) {
                return [new Decision(false, 'graphql_guest_denied', 403), $context];
            }
            if (!empty($rule['networks'])) {
                try {
                    $proxies = trim($this->settings->trustedProxyNetworks());
                    $ip = ClientIpResolver::resolve($base->peerIp(), $base->forwardedFor(),
                        $proxies === '' ? [] : Networks::parse($proxies));
                } catch (\InvalidArgumentException $exception) {
                    $ip = null;
                }
                if ($ip === null || !Networks::contains($rule['networks'], $ip)) {
                    return [new Decision(false, 'graphql_ip_not_allowed', 403), $context];
                }
            }
            $integrationOnly = (bool) ($rule['integration_only'] ?? false);
            $mode = $rule['integration_mode'] ?? 'any';
            if ($integrationOnly || $mode === 'allowlist') {
                $isIntegration = $base->actorType() === UserContextInterface::USER_TYPE_INTEGRATION;
                if (!$isIntegration && $integrationOnly) {
                    return [new Decision(false, 'graphql_integration_denied', 403), $context];
                }
                if ($isIntegration) {
                    $id = $base->actorId();
                    if ($id === null || !$this->restPolicies->isActiveIntegration($id)
                        || ($mode === 'allowlist' && !in_array($id, $rule['integration_ids'] ?? [], true))) {
                        return [new Decision(false, 'graphql_integration_denied', 403), $context];
                    }
                }
            }
            if (($rule['max_requests'] ?? 0) > 0 && ($rule['window_seconds'] ?? 0) > 0) {
                $rateRules['graphql:' . $field] = [
                    'max_requests' => (int) $rule['max_requests'],
                    'window_seconds' => (int) $rule['window_seconds'],
                ];
            }
        }
        if ($rateRules !== []) {
            $rateDecision = $this->limiter->evaluateRules($base, $rateRules, array_keys($rateRules), $simulate);
            if ($rateDecision !== null) {
                return [$rateDecision, $this->at($base, count($fields) === 1
                    ? '/graphql/' . $fields[0] : '/graphql/_multiple')];
            }
        }
        return [new Decision(true, 'no_mss_veto', 0), $this->at($base,
            count($fields) === 1 ? '/graphql/' . $fields[0] : '/graphql/_multiple')];
    }

    private function at(RequestContext $base, string $template): RequestContext
    {
        return new RequestContext('graphql', $template, $base->method(), false, $base->isGuestActor(),
            $base->peerIp(), $base->forwardedFor(), $base->actorType(), $base->actorId());
    }
}
