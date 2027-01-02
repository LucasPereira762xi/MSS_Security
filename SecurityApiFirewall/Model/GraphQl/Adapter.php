<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\GraphQl;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\GraphQl\Controller\GraphQl as Controller;
use Magento\GraphQl\Controller\HttpRequestProcessor;
use Magento\GraphQl\Model\Query\ContextFactoryInterface;
use MSS\SecurityApiFirewall\Model\BlockEventPublisher;
use MSS\SecurityApiFirewall\Model\History\Recorder as HistoryRecorder;
use MSS\SecurityApiFirewall\Model\Learning\Recorder as LearningRecorder;
use MSS\SecurityApiFirewall\Model\Learning\Session;
use MSS\SecurityApiFirewall\Model\Metrics\Recorder as MetricsRecorder;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use Psr\Log\LoggerInterface;

class Adapter
{
    public function __construct(private Settings $settings, private RequestReader $reader, private Inspector $inspector,
        private Guard $guard, private ContextFactoryInterface $contextFactory,
        private HttpRequestProcessor $requestProcessor, private HttpResponse $response,
        private BlockEventPublisher $events, private HistoryRecorder $history,
        private MetricsRecorder $metrics, private Clock $clock, private LoggerInterface $logger,
        private ?Session $learningSession = null, private ?LearningRecorder $learningRecorder = null)
    {
    }

    public function aroundDispatch(Controller $subject, callable $proceed, RequestInterface $request)
    {
        try {
            $learningMode = $this->learningSession?->mode();
        } catch (\Throwable $ignored) {
            $learningMode = null;
        }
        $observe = $this->settings->isObserve();
        if (!$request instanceof HttpRequest || (!$this->settings->isGraphQlEnabled()
            && $learningMode === null && !$observe)) {
            return $proceed($request);
        }
        $simulate = $learningMode !== null || $observe;
        $start = hrtime(true);
        $context = new RequestContext('graphql', '/graphql/_unknown', (string) $request->getMethod());
        $resultType = 'native_failure';
        $inspection = null;
        try {
            try {
                $this->requestProcessor->validateRequest($request);
            } catch (\Throwable $nativeError) {
                return $proceed($request); // Keep native method and content-type errors.
            }
            try {
                $identity = $this->contextFactory->create();
                $type = $identity->getUserType();
                $id = $identity->getUserId();
                $trusted = in_array($type, [UserContextInterface::USER_TYPE_ADMIN,
                    UserContextInterface::USER_TYPE_CUSTOMER, UserContextInterface::USER_TYPE_INTEGRATION], true)
                    && is_int($id) && $id > 0;
                $peer = $request->getServer('REMOTE_ADDR');
                $forwarded = $request->getServer('HTTP_X_FORWARDED_FOR');
                $context = new RequestContext('graphql', '/graphql', (string) $request->getMethod(),
                    false, !$trusted, is_string($peer) ? $peer : null,
                    is_string($forwarded) ? $forwarded : null, is_int($type) ? $type : null,
                    is_int($id) && $id > 0 ? $id : null);
            } catch (\Throwable $exception) {
                $this->warn($exception);
                return $proceed($request);
            }
            try {
                $query = $this->reader->read($request, $this->settings->graphQlMaxBytes());
            } catch (\LengthException $exception) {
                if ($simulate) {
                    return $this->native($proceed, $request, $resultType, true);
                }
                return $this->deny($context, new Decision(false, 'graphql_query_too_large', 403), $resultType);
            } catch (\InvalidArgumentException $exception) {
                if ($simulate) {
                    return $this->native($proceed, $request, $resultType, true);
                }
                return $this->deny($context, new Decision(false, 'graphql_batch_unsupported', 403), $resultType);
            }
            if ($query === null) {
                return $this->native($proceed, $request, $resultType);
            }
            try {
                $inspection = $this->inspector->inspect($query);
            } catch (\InvalidArgumentException $exception) {
                if ($simulate) {
                    return $this->native($proceed, $request, $resultType, true);
                }
                return $this->deny($context, new Decision(false, 'graphql_invalid_operation', 403), $resultType);
            } catch (\Throwable $nativeSyntaxError) {
                return $this->native($proceed, $request, $resultType);
            }
            try {
                [$decision, $context] = $this->guard->evaluate($inspection, $context, $simulate);
            } catch (\Throwable $exception) {
                $this->warn($exception);
                return $this->native($proceed, $request, $resultType);
            }
            if (!$decision->isAllowed()) {
                if ($simulate) {
                    return $this->native($proceed, $request, $resultType, true);
                }
                return $this->deny($context, $decision, $resultType);
            }
            return $this->native($proceed, $request, $resultType);
        } finally {
            try {
                $actors = [UserContextInterface::USER_TYPE_GUEST => 'guest',
                    UserContextInterface::USER_TYPE_CUSTOMER => 'customer',
                    UserContextInterface::USER_TYPE_ADMIN => 'admin',
                    UserContextInterface::USER_TYPE_INTEGRATION => 'integration'];
                $this->metrics->record($context->template(), $context->method(),
                    $actors[$context->actorType()] ?? 'unknown', $resultType,
                    (int) max(0, round((hrtime(true) - $start) / 1000000)), $this->clock->now(), 'graphql');
            } catch (\Throwable $ignored) {
                // Metrics cannot change a GraphQL response.
            }
            try {
                $runId = $learningMode === 'learning' ? $this->learningSession?->activeId() : null;
                if ($runId !== null && is_array($inspection) && $this->learningRecorder !== null) {
                    $outcome = $resultType === 'native_failure' ? 'native_failure'
                        : ($resultType === 'would_block' ? 'would_block' : 'native_success');
                    foreach (array_unique($inspection['fields'] ?? []) as $field) {
                        if (!PolicyRepository::validField($field)) {
                            continue;
                        }
                        $this->learningRecorder->record($runId,
                            new RequestContext('graphql', '/graphql/' . $field, $context->method(), false,
                                $context->isGuestActor(), $context->peerIp(), $context->forwardedFor(),
                                $context->actorType(), $context->actorId()), $outcome, $this->clock->now());
                    }
                }
            } catch (\Throwable $ignored) {
                // Learning storage never changes a GraphQL response.
            }
        }
    }

    private function native(callable $proceed, RequestInterface $request, string &$resultType,
        bool $wouldBlock = false)
    {
        $resultType = 'native_failure';
        $response = $proceed($request);
        $resultType = $response->getHttpResponseCode() >= 400 || $this->hasErrors((string) $response->getBody())
            ? 'native_failure' : 'allowed';
        if ($wouldBlock && $resultType === 'allowed') {
            $resultType = 'would_block';
        }
        return $response;
    }

    private function hasErrors(string $body): bool
    {
        if (strpos($body, '"errors"') === false) {
            return false;
        }
        $data = json_decode($body, true);
        return is_array($data) && !empty($data['errors']);
    }

    private function deny(RequestContext $context, Decision $decision, string &$resultType): HttpResponse
    {
        $resultType = 'mss_blocked';
        $parentId = null;
        try {
            $parentId = $this->events->publish($context, $decision->reason());
        } catch (\Throwable $ignored) {
        }
        try {
            $this->history->record($context, $decision, $parentId);
        } catch (\Throwable $ignored) {
        }
        $this->response->setHttpResponseCode($decision->httpStatus());
        $this->response->setHeader('Content-Type', 'application/json; charset=utf-8', true);
        $this->response->setHeader('Cache-Control', 'no-store', true);
        if ($decision->retryAfter() !== null) {
            $this->response->setHeader('Retry-After', (string) $decision->retryAfter(), true);
        }
        $this->response->setBody(json_encode(['errors' => [['message' => $decision->httpStatus() === 429
            ? 'Too Many Requests' : 'Forbidden']]], JSON_THROW_ON_ERROR));
        return $this->response;
    }

    private function warn(\Throwable $exception): void
    {
        $this->logger->warning('GraphQL firewall evaluation unavailable',
            ['exception_class' => get_class($exception)]);
    }
}
