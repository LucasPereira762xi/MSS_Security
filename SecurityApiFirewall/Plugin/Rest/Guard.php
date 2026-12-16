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
        $guestActor = false;
        if ($anonymousRoute && $this->settings->isGuestDenied()) {
            $type = $this->userContext->getUserType();
            $id = $this->userContext->getUserId();
            $guestActor = !in_array($type, [UserContextInterface::USER_TYPE_CUSTOMER,
                UserContextInterface::USER_TYPE_ADMIN, UserContextInterface::USER_TYPE_INTEGRATION], true)
                || (int) $id <= 0;
        }
        $context = new RequestContext('rest', '/' . ltrim($route->getRoutePath(), '/'),
            $this->request->getHttpMethod(), $anonymousRoute, $guestActor);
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
