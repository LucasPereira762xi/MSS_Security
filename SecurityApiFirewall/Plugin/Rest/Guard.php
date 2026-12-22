<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Plugin\Rest;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\Webapi\Rest\Request;
use Magento\Webapi\Controller\Rest\RequestValidator;
use Magento\Webapi\Controller\Rest\Router;
use MSS\SecurityApiFirewall\Model\BlockEventPublisher;
use MSS\SecurityApiFirewall\Model\BlockedRequestException;
use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\Settings;

class Guard
{
    public function __construct(private Settings $settings, private Engine $engine, private Router $router,
        private Request $request, private BlockEventPublisher $events, private UserContextInterface $userContext)
    {
    }

    public function aroundValidate(RequestValidator $subject, callable $proceed)
    {
        $result = $proceed();
        if (!$this->settings->isEnabled()) {
            return $result;
        }
        $route = $this->router->match($this->request);
        $anonymousRoute = in_array('anonymous', $route->getAclResources(), true);
        $actorType = $this->userContext->getUserType();
        $actorId = $this->userContext->getUserId();
        $actorType = is_int($actorType) ? $actorType : null;
        $actorId = is_numeric($actorId) && (int) $actorId > 0 ? (int) $actorId : null;
        $guestActor = false;
        if ($anonymousRoute && $this->settings->isGuestDenied()) {
            $guestActor = !in_array($actorType, [UserContextInterface::USER_TYPE_CUSTOMER,
                UserContextInterface::USER_TYPE_ADMIN, UserContextInterface::USER_TYPE_INTEGRATION], true)
                || $actorId === null;
        }
        $peer = $this->request->getServer('REMOTE_ADDR');
        $forwardedFor = $this->request->getServer('HTTP_X_FORWARDED_FOR');
        $context = new RequestContext('rest', '/' . ltrim($route->getRoutePath(), '/'),
            $this->request->getHttpMethod(), $anonymousRoute, $guestActor,
            is_string($peer) ? $peer : null, is_string($forwardedFor) ? $forwardedFor : null,
            $actorType, $actorId);
        $decision = $this->engine->evaluate($context);
        if (!$decision->isAllowed()) {
            try {
                $this->events->publish($context, $decision->reason());
            } catch (\Throwable $ignored) {
                // An already denied request stays denied if telemetry is unavailable.
            }
            throw new BlockedRequestException(__('Forbidden'), 0, $decision->httpStatus());
        }
        return $result;
    }
}
