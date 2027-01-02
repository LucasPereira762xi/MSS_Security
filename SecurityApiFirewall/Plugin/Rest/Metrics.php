<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Plugin\Rest;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Webapi\Rest\Request;
use Magento\Webapi\Controller\Rest;
use Magento\Webapi\Controller\Rest\Router;
use MSS\SecurityApiFirewall\Model\Metrics\Recorder;
use MSS\SecurityApiFirewall\Model\Metrics\Trace;
use MSS\SecurityApiFirewall\Model\Learning\Recorder as LearningRecorder;
use MSS\SecurityApiFirewall\Model\Learning\Session;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;

class Metrics
{
    public function __construct(private Settings $settings, private Trace $trace, private Recorder $recorder,
        private Router $router, private Request $request, private UserContextInterface $actor,
        private Clock $clock, private ?Session $learningSession = null,
        private ?LearningRecorder $learningRecorder = null)
    {
    }

    public function aroundDispatch(Rest $subject, callable $proceed, RequestInterface $request)
    {
        $this->trace->reset();
        try {
            $monitor = $this->settings->isMonitoringEnabled();
        } catch (\Throwable $ignored) {
            $monitor = false;
        }
        if (!$monitor) {
            return $proceed($request);
        }
        $start = hrtime(true);
        $nativeFailure = false;
        try {
            $response = $proceed($request);
            $nativeFailure = $response->isException() || $response->getHttpResponseCode() >= 400;
            return $response;
        } catch (\Throwable $exception) {
            $nativeFailure = true;
            throw $exception;
        } finally {
            $context = null;
            try {
                $context = $this->trace->context();
                $template = '_unknown';
                if ($context === null) {
                    try {
                        $template = '/' . ltrim($this->router->match($this->request)->getRoutePath(), '/');
                    } catch (\Throwable $ignored) {
                        // Unknown or malformed routes share one bounded bucket.
                    }
                } else {
                    $template = $context->template();
                }
                $type = $context === null ? $this->actor->getUserType() : $context->actorType();
                $actors = [UserContextInterface::USER_TYPE_GUEST => 'guest',
                    UserContextInterface::USER_TYPE_CUSTOMER => 'customer',
                    UserContextInterface::USER_TYPE_ADMIN => 'admin',
                    UserContextInterface::USER_TYPE_INTEGRATION => 'integration'];
                $this->recorder->record($template, $context === null ? (string) $this->request->getMethod() : $context->method(),
                    $actors[$type] ?? 'unknown', $this->trace->result($nativeFailure),
                    (int) max(0, round((hrtime(true) - $start) / 1000000)), $this->clock->now());
            } catch (\Throwable $ignored) {
                // Telemetry never changes the REST result.
            }
            try {
                $runId = $this->learningSession?->activeId();
                if ($runId !== null && $this->learningRecorder !== null) {
                    $sampleContext = $context ?? new RequestContext('rest', $template ?? '_unknown',
                        (string) $this->request->getMethod(), false, false, null, null,
                        is_int($type ?? null) ? $type : null);
                    $outcome = $nativeFailure ? 'native_failure'
                        : ($this->trace->result(false) === 'would_block' ? 'would_block' : 'native_success');
                    $this->learningRecorder->record($runId, $sampleContext, $outcome, $this->clock->now());
                }
            } catch (\Throwable $ignored) {
                // Baseline storage never changes the REST result.
            }
        }
    }
}
