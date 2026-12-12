<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Plugin\Rest;

use Magento\Framework\Webapi\Exception as WebapiException;
use Magento\Framework\Webapi\Rest\Request;
use Magento\Webapi\Controller\Rest\RequestValidator;
use Magento\Webapi\Controller\Rest\Router;
use MSS\SecurityApiFirewall\Model\BlockEventPublisher;
use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\Settings;

class Guard
{
    public function __construct(private Settings $settings, private Engine $engine, private Router $router,
        private Request $request, private BlockEventPublisher $events)
    {
    }

    public function aroundValidate(RequestValidator $subject, callable $proceed)
    {
        $result = $proceed();
        if (!$this->settings->isEnabled()) {
            return $result;
        }
        $route = $this->router->match($this->request);
        $context = new RequestContext('rest', '/' . ltrim($route->getRoutePath(), '/'), $this->request->getHttpMethod());
        $decision = $this->engine->evaluate($context);
        if (!$decision->isAllowed()) {
            try {
                $this->events->publish($context, $decision->reason());
            } catch (\Throwable $ignored) {
                // An already denied request stays denied if telemetry is unavailable.
            }
            $message = $decision->reason() === 'method_disabled'
                ? __('This API method is disabled.') : __('This API endpoint is disabled.');
            throw new WebapiException($message, 0, $decision->httpStatus());
        }
        return $result;
    }
}
