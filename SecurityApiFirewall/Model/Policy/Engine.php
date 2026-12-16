<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Policy;

use MSS\SecurityApiFirewall\Model\Settings;

class Engine
{
    public function __construct(private Settings $settings, private Repository $repository)
    {
    }

    public function evaluate(RequestContext $context): Decision
    {
        if (!$this->settings->isEnabled()) {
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
        return new Decision(true, 'no_mss_veto', 0);
    }
}
