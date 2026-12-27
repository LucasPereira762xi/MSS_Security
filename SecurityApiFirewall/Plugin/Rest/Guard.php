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
use MSS\SecurityApiFirewall\Model\Metrics\Trace;
use MSS\SecurityApiFirewall\Model\History\Recorder as HistoryRecorder;

class Guard
{
    public function __construct(private Settings $settings, private Engine $engine, private Router $router,
        private Request $request, private BlockEventPublisher $events, private UserContextInterface $userContext,
        private ?Trace $trace = null, private ?HistoryRecorder $history = null)
    {
    }

    public function aroundValidate(RequestValidator $subject, callable $proceed)
    {
        $result = $proceed();
        $observe = $this->settings->isObserve();
        if (!$observe && !$this->settings->isEnabled()) {
            return $result;
        }
        try {
            return $this->validatePolicy($result, $observe);
        } catch (\Throwable $exception) {
            if ($observe) {
                return $result;
            }
            throw $exception;
        }
    }

    private function validatePolicy($result, bool $observe)
    {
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
        $decision = $this->engine->evaluate($context, $observe);
        $this->trace?->capture($context, $decision, $observe);
        if ($observe) {
            return $result;
        }
        if (!$decision->isAllowed()) {
            $parentEventId = null;
            try {
                $parentEventId = $this->events->publish($context, $decision->reason());
            } catch (\Throwable $ignored) {
                // An already denied request stays denied if telemetry is unavailable.
            }
            try {
                $this->history?->record($context, $decision, $parentEventId);
            } catch (\Throwable $ignored) {
                // History storage never changes an enforcement decision.
            }
            $exception = new BlockedRequestException(
                __($decision->httpStatus() === 429 ? 'Too Many Requests' : 'Forbidden'),
                0, $decision->httpStatus());
            if ($decision->retryAfter() !== null) {
                $exception->setRetryAfter($decision->retryAfter());
            }
            throw $exception;
        }
        return $result;
    }
}
