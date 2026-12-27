<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Policy;

use Magento\Authorization\Model\UserContextInterface;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Model\Ip\ClientIpResolver;
use MSS\SecurityApiFirewall\Model\Ip\Networks;
use MSS\SecurityApiFirewall\Model\RateLimit\Limiter;

class Engine
{
    public function __construct(private Settings $settings, private Repository $repository,
        private ?Limiter $limiter = null)
    {
    }

    public function evaluate(RequestContext $context, bool $simulate = false): Decision
    {
        if (!$simulate && !$this->settings->isEnabled()) {
            return new Decision(true, 'firewall_disabled', 0);
        }
        $policy = $this->repository->snapshot();
        if (($policy[$context->template()] ?? true) === false) {
            return new Decision(false, 'endpoint_disabled', 403);
        }
        $methods = $this->repository->methodSnapshot();
        if (($methods[$context->template() . '|' . $context->method()] ?? 'inherit') === 'deny') {
            return new Decision(false, 'method_disabled', 403);
        }
        if ($context->isAnonymousRoute() && $context->isGuestActor() && $this->settings->isGuestDenied()) {
            $exceptions = $this->repository->guestExceptionSnapshot();
            if (!($exceptions[$context->template() . '|*'] ?? false)
                && !($exceptions[$context->template() . '|' . $context->method()] ?? false)) {
                return new Decision(false, 'guest_denied', 403);
            }
        }
        $ipPolicies = $this->repository->ipSnapshot();
        $applicable = [];
        foreach (['global', $context->template() . '|*', $context->template() . '|' . $context->method()] as $key) {
            if (isset($ipPolicies[$key])) {
                $applicable[] = $ipPolicies[$key];
            }
        }
        if ($applicable !== []) {
            try {
                $proxyConfig = $this->settings->trustedProxyNetworks();
                $proxies = trim($proxyConfig) === '' ? [] : Networks::parse($proxyConfig);
                $ip = ClientIpResolver::resolve($context->peerIp(), $context->forwardedFor(), $proxies);
            } catch (\InvalidArgumentException $exception) {
                $ip = null;
            }
            foreach ($applicable as $networks) {
                if ($ip === null || !Networks::contains($networks, $ip)) {
                    return new Decision(false, 'ip_not_allowed', 403);
                }
            }
        }
        $integrationPolicies = $this->repository->integrationSnapshot();
        $activeIntegration = null;
        foreach ([$context->template() . '|*', $context->template() . '|' . $context->method()] as $key) {
            if (!isset($integrationPolicies[$key])) {
                continue;
            }
            $rule = $integrationPolicies[$key];
            $isIntegration = $context->actorType() === UserContextInterface::USER_TYPE_INTEGRATION;
            if (!$isIntegration) {
                if ($rule['integration_only']) {
                    return new Decision(false, 'integration_denied', 403);
                }
                continue;
            }
            $id = $context->actorId();
            if ($id === null || $id <= 0) {
                return new Decision(false, 'integration_denied', 403);
            }
            if ($activeIntegration === null) {
                $activeIntegration = $this->repository->isActiveIntegration($id);
            }
            if (!$activeIntegration
                || ($rule['mode'] === 'allowlist' && !in_array($id, $rule['ids'], true))) {
                return new Decision(false, 'integration_denied', 403);
            }
        }
        if ($this->limiter !== null) {
            $rateDecision = $this->limiter->evaluate($context, $simulate);
            if ($rateDecision !== null) {
                return $rateDecision;
            }
        }
        return new Decision(true, 'no_mss_veto', 0);
    }
}
