<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Webapi\Rest\Request;
use Magento\Framework\Webapi\Rest\Response;
use Magento\Webapi\Controller\Rest;
use Magento\Webapi\Controller\Rest\Router;
use Magento\Webapi\Controller\Rest\Router\Route;
use MSS\SecurityApiFirewall\Model\Metrics\Recorder;
use MSS\SecurityApiFirewall\Model\Learning\Recorder as LearningRecorder;
use MSS\SecurityApiFirewall\Model\Learning\Session;
use MSS\SecurityApiFirewall\Model\Metrics\Trace;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Plugin\Rest\Metrics;
use PHPUnit\Framework\TestCase;

class RestMetricsTest extends TestCase
{
    public function testRepeatedRouteMatchStillRecordsOneRequest(): void
    {
        $trace = new Trace();
        $recorder = $this->createMock(Recorder::class);
        $recorder->expects(self::once())->method('record')->with('/V1/test/:id', 'GET', 'customer', 'allowed', self::anything(), 7200);
        $plugin = $this->plugin($trace, $recorder);
        $response = $this->createMock(Response::class);
        $response->method('isException')->willReturn(false);
        $plugin->aroundDispatch($this->createMock(Rest::class), function () use ($trace, $response) {
            $context = new RequestContext('rest', '/V1/test/:id', 'GET', false, false, null, null,
                UserContextInterface::USER_TYPE_CUSTOMER, 7);
            $trace->capture($context, new Decision(true, 'no_mss_veto', 0), false);
            $trace->capture($context, new Decision(true, 'no_mss_veto', 0), false);
            return $response;
        }, $this->createMock(RequestInterface::class));
    }

    public function testLearningRecordsSimulatedDenialOnlyOnceAfterNativeSuccess(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isMonitoringEnabled')->willReturn(true);
        $trace = new Trace();
        $learning = $this->createMock(LearningRecorder::class);
        $learning->expects(self::once())->method('record')->with(5,
            self::callback(static fn (RequestContext $context): bool => $context->template() === '/V1/test'),
            'would_block', 7200);
        $session = $this->createMock(Session::class);
        $session->method('activeId')->willReturn(5);
        $response = $this->createMock(Response::class);
        $response->method('getHttpResponseCode')->willReturn(200);
        $request = $this->createMock(Request::class);
        $request->method('getMethod')->willReturn('GET');
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(7200);
        $plugin = new Metrics($settings, $trace, $this->createMock(Recorder::class),
            $this->createMock(Router::class), $request, $this->createMock(UserContextInterface::class),
            $clock, $session, $learning);
        $plugin->aroundDispatch($this->createMock(Rest::class), static function () use ($trace, $response) {
            $trace->capture(new RequestContext('rest', '/V1/test', 'GET'),
                new Decision(false, 'endpoint_disabled', 403), true);
            return $response;
        }, $this->createMock(RequestInterface::class));
    }

    public function testLearningRecordsNativeFailureBeforePolicyTraceWithoutIntegrationIdentity(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isMonitoringEnabled')->willReturn(true);
        $session = $this->createMock(Session::class);
        $session->method('activeId')->willReturn(5);
        $learning = $this->createMock(LearningRecorder::class);
        $learning->expects(self::once())->method('record')->with(5,
            self::callback(static fn (RequestContext $context): bool =>
                $context->template() === '/V1/test/:id' && $context->actorId() === null),
            'native_failure', 7200);
        $router = $this->createMock(Router::class);
        $router->method('match')->willReturn(new Route('/V1/test/:id'));
        $request = $this->createMock(Request::class);
        $request->method('getMethod')->willReturn('GET');
        $actor = $this->createMock(UserContextInterface::class);
        $actor->method('getUserType')->willReturn(UserContextInterface::USER_TYPE_INTEGRATION);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(7200);
        $plugin = new Metrics($settings, new Trace(), $this->createMock(Recorder::class),
            $router, $request, $actor, $clock, $session, $learning);
        $response = $this->createMock(Response::class);
        $response->method('getHttpResponseCode')->willReturn(401);
        $plugin->aroundDispatch($this->createMock(Rest::class), static fn () => $response,
            $this->createMock(RequestInterface::class));
    }

    public function testNativeFailureAndMssDenialAreDistinct(): void
    {
        $trace = new Trace();
        $results = [];
        $recorder = $this->createMock(Recorder::class);
        $recorder->method('record')->willReturnCallback(static function ($template, $method, $actor, $result) use (&$results): void {
            $results[] = $result;
        });
        $plugin = $this->plugin($trace, $recorder);
        $response = $this->createMock(Response::class);
        $response->method('isException')->willReturn(true);
        $request = $this->createMock(RequestInterface::class);
        $plugin->aroundDispatch($this->createMock(Rest::class), static fn () => $response, $request);
        $plugin->aroundDispatch($this->createMock(Rest::class), function () use ($trace, $response) {
            $trace->capture(new RequestContext('rest', '/V1/test/:id', 'GET', false, false, null, null, null, null),
                new Decision(false, 'endpoint_disabled', 403), false);
            return $response;
        }, $request);
        self::assertSame(['native_failure', 'mss_blocked'], $results);
    }

    public function testUnknownPathCannotBecomeMetricDimension(): void
    {
        $trace = new Trace();
        $recorder = $this->createMock(Recorder::class);
        $recorder->expects(self::once())->method('record')->with('_unknown', 'GET', 'guest', 'native_failure', self::anything(), 7200);
        $plugin = $this->plugin($trace, $recorder, true);
        $response = $this->createMock(Response::class);
        $response->method('isException')->willReturn(true);
        $plugin->aroundDispatch($this->createMock(Rest::class), static fn () => $response,
            $this->createMock(RequestInterface::class));
    }

    public function testNativeFailureWinsWhenObservePredictedVeto(): void
    {
        $trace = new Trace();
        $trace->capture(new RequestContext('rest', '/V1/test', 'GET', true, true, null, null, null, null),
            new Decision(false, 'endpoint_disabled', 403), true);
        self::assertSame('native_failure', $trace->result(true));
        self::assertSame('would_block', $trace->result(false));
    }

    public function testStorageFailureDoesNotChangeNativeResponse(): void
    {
        $recorder = $this->createMock(Recorder::class);
        $recorder->method('record')->willThrowException(new \RuntimeException('storage unavailable'));
        $response = $this->createMock(Response::class);
        $response->method('isException')->willReturn(false);
        self::assertSame($response, $this->plugin(new Trace(), $recorder)->aroundDispatch(
            $this->createMock(Rest::class), static fn () => $response,
            $this->createMock(RequestInterface::class)));
    }

    public function testMonitoringConfigFailureDoesNotChangeNativeResponse(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isMonitoringEnabled')->willThrowException(new \RuntimeException('config unavailable'));
        $recorder = $this->createMock(Recorder::class);
        $recorder->expects(self::never())->method('record');
        $plugin = new Metrics($settings, new Trace(), $recorder, $this->createMock(Router::class),
            $this->createMock(Request::class), $this->createMock(UserContextInterface::class),
            $this->createMock(Clock::class));
        $response = $this->createMock(Response::class);
        self::assertSame($response, $plugin->aroundDispatch($this->createMock(Rest::class),
            static fn () => $response, $this->createMock(RequestInterface::class)));
    }

    public function testNativeHttpErrorWithoutExceptionIsNotCountedAsAllowed(): void
    {
        $recorder = $this->createMock(Recorder::class);
        $recorder->expects(self::once())->method('record')
            ->with('/V1/test/:id', 'GET', 'guest', 'native_failure', self::anything(), 7200);
        $response = $this->createMock(Response::class);
        $response->method('isException')->willReturn(false);
        $response->method('getHttpResponseCode')->willReturn(404);
        $this->plugin(new Trace(), $recorder)->aroundDispatch($this->createMock(Rest::class),
            static fn () => $response, $this->createMock(RequestInterface::class));
    }

    public function testInvalidMethodUsesBoundedOtherBucket(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isMonitoringEnabled')->willReturn(true);
        $router = $this->createMock(Router::class);
        $router->method('match')->willThrowException(new \RuntimeException('no route'));
        $request = $this->createMock(Request::class);
        $request->method('getHttpMethod')->willThrowException(new \RuntimeException('invalid method'));
        $request->method('getMethod')->willReturn('OPTIONS');
        $recorder = $this->createMock(Recorder::class);
        $recorder->expects(self::once())->method('record')
            ->with('_unknown', 'OPTIONS', 'guest', 'native_failure', self::anything(), 7200);
        $actor = $this->createMock(UserContextInterface::class);
        $actor->method('getUserType')->willReturn(UserContextInterface::USER_TYPE_GUEST);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(7200);
        $plugin = new Metrics($settings, new Trace(), $recorder, $router, $request, $actor, $clock);
        $response = $this->createMock(Response::class);
        $response->method('isException')->willReturn(true);
        $plugin->aroundDispatch($this->createMock(Rest::class), static fn () => $response,
            $this->createMock(RequestInterface::class));
    }

    private function plugin(Trace $trace, Recorder $recorder, bool $unknown = false): Metrics
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isMonitoringEnabled')->willReturn(true);
        $router = $this->createMock(Router::class);
        if ($unknown) {
            $router->method('match')->willThrowException(new \RuntimeException('unknown path'));
        } else {
            $router->method('match')->willReturn(new Route('/V1/test/:id'));
        }
        $request = $this->createMock(Request::class);
        $request->method('getMethod')->willReturn('GET');
        $actor = $this->createMock(UserContextInterface::class);
        $actor->method('getUserType')->willReturn(UserContextInterface::USER_TYPE_GUEST);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(7200);
        return new Metrics($settings, $trace, $recorder, $router, $request, $actor, $clock);
    }
}
