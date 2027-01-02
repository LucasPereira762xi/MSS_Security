<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\GraphQl\Controller\GraphQl as Controller;
use Magento\GraphQl\Controller\HttpRequestProcessor;
use Magento\GraphQl\Model\Query\ContextFactoryInterface;
use Magento\GraphQl\Model\Query\ContextInterface;
use MSS\SecurityApiFirewall\Model\BlockEventPublisher;
use MSS\SecurityApiFirewall\Model\GraphQl\Adapter;
use MSS\SecurityApiFirewall\Model\GraphQl\Guard;
use MSS\SecurityApiFirewall\Model\GraphQl\Inspector;
use MSS\SecurityApiFirewall\Model\GraphQl\RequestReader;
use MSS\SecurityApiFirewall\Model\History\Recorder as HistoryRecorder;
use MSS\SecurityApiFirewall\Model\Learning\Recorder as LearningRecorder;
use MSS\SecurityApiFirewall\Model\Learning\Session;
use MSS\SecurityApiFirewall\Model\Metrics\Recorder as MetricsRecorder;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class GraphQlAdapterTest extends TestCase
{
    public function testObserveAfterLearningEndStillSimulatesGraphQlVeto(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(true);
        $settings->method('isObserve')->willReturn(true);
        $session = $this->createMock(Session::class);
        $session->method('mode')->willReturn(null);
        $request = $this->createMock(HttpRequest::class);
        $request->method('isPost')->willReturn(true);
        $request->method('getContent')->willReturn('{"query":"{ products(search:\"x\") { total_count } }"}');
        $request->method('getMethod')->willReturn('POST');
        $factory = $this->createMock(ContextFactoryInterface::class);
        $factory->method('create')->willReturn($this->createMock(ContextInterface::class));
        $guard = $this->createMock(Guard::class);
        $guard->expects(self::once())->method('evaluate')->with(self::anything(), self::anything(), true)
            ->willReturn([new Decision(false, 'graphql_field_disabled', 403),
                new RequestContext('graphql', '/graphql/Query.products', 'POST')]);
        $history = $this->createMock(HistoryRecorder::class);
        $history->expects(self::never())->method('record');
        $events = $this->createMock(BlockEventPublisher::class);
        $events->expects(self::never())->method('publish');
        $response = $this->createMock(HttpResponse::class);
        $response->method('getHttpResponseCode')->willReturn(200);
        $response->method('getBody')->willReturn('{"data":{"products":{}}}');
        $adapter = new Adapter($settings, new RequestReader(), new Inspector(), $guard,
            $factory, $this->createMock(HttpRequestProcessor::class), $response,
            $events, $history, $this->createMock(MetricsRecorder::class),
            $this->createMock(Clock::class), $this->createMock(LoggerInterface::class), $session);
        $called = false;
        self::assertSame($response, $adapter->aroundDispatch($this->createMock(Controller::class),
            static function () use (&$called, $response) { $called = true; return $response; }, $request));
        self::assertTrue($called);
    }

    public function testLearningSimulatesGraphQlDenyAndRecordsEachRootFieldOnce(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(false);
        $settings->method('graphQlMaxBytes')->willReturn(0);
        $session = $this->createMock(Session::class);
        $session->method('mode')->willReturn('learning');
        $session->method('activeId')->willReturn(5);
        $request = $this->createMock(HttpRequest::class);
        $request->method('isPost')->willReturn(true);
        $request->method('getContent')->willReturn('{"query":"{ a: products(search:\"x\") { total_count } b: products(search:\"x\") { total_count } }"}');
        $request->method('getMethod')->willReturn('POST');
        $identity = $this->createMock(ContextInterface::class);
        $factory = $this->createMock(ContextFactoryInterface::class);
        $factory->method('create')->willReturn($identity);
        $guard = $this->createMock(Guard::class);
        $guard->expects(self::once())->method('evaluate')->with(self::callback(
            static fn (array $inspection): bool => $inspection['fields'] === ['Query.products']),
            self::anything(), true)->willReturn([new Decision(false, 'graphql_field_disabled', 403),
                new RequestContext('graphql', '/graphql/Query.products', 'POST')]);
        $learning = $this->createMock(LearningRecorder::class);
        $learning->expects(self::once())->method('record')->with(5,
            self::callback(static fn (RequestContext $context): bool => $context->template() === '/graphql/Query.products'),
            'would_block', 7200);
        $history = $this->createMock(HistoryRecorder::class);
        $history->expects(self::never())->method('record');
        $events = $this->createMock(BlockEventPublisher::class);
        $events->expects(self::never())->method('publish');
        $metrics = $this->createMock(MetricsRecorder::class);
        $response = $this->createMock(HttpResponse::class);
        $response->method('getHttpResponseCode')->willReturn(200);
        $response->method('getBody')->willReturn('{"data":{"products":{}}}');
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(7200);
        $adapter = new Adapter($settings, new RequestReader(), new Inspector(), $guard,
            $factory, $this->createMock(HttpRequestProcessor::class), $response,
            $events, $history, $metrics, $clock, $this->createMock(LoggerInterface::class),
            $session, $learning);
        $called = false;
        self::assertSame($response, $adapter->aroundDispatch($this->createMock(Controller::class),
            static function () use (&$called, $response) { $called = true; return $response; }, $request));
        self::assertTrue($called);
    }

    public function testDeniedRootFieldReturnsGraphQlErrorsWithoutInvokingControllerOrResolver(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(true);
        $settings->method('graphQlMaxBytes')->willReturn(0);
        $request = $this->createMock(HttpRequest::class);
        $request->method('isPost')->willReturn(true);
        $request->method('getContent')->willReturn('{"query":"{ products(search:\"x\") { items { sku } } }"}');
        $request->method('getMethod')->willReturn('POST');
        $request->method('getServer')->willReturn('192.0.2.5');
        $identity = $this->createMock(ContextInterface::class);
        $identity->method('getUserType')->willReturn(null);
        $identity->method('getUserId')->willReturn(null);
        $factory = $this->createMock(ContextFactoryInterface::class);
        $factory->method('create')->willReturn($identity);
        $guard = $this->createMock(Guard::class);
        $guard->method('evaluate')->willReturn([new Decision(false, 'graphql_field_disabled', 403),
            new RequestContext('graphql', '/graphql/Query.products', 'POST')]);
        $history = $this->createMock(HistoryRecorder::class);
        $history->expects(self::once())->method('record');
        $events = $this->createMock(BlockEventPublisher::class);
        $events->expects(self::once())->method('publish')->willReturn(12);
        $metrics = $this->createMock(MetricsRecorder::class);
        $metrics->expects(self::once())->method('record');
        $response = $this->createMock(HttpResponse::class);
        $response->expects(self::once())->method('setHttpResponseCode')->with(403);
        $response->expects(self::once())->method('setBody')->with(self::callback(
            fn ($body) => isset(json_decode($body, true)['errors'][0]['message'])));
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(1000);
        $adapter = new Adapter($settings, new RequestReader(), new Inspector(), $guard,
            $factory, $this->createMock(HttpRequestProcessor::class), $response,
            $events, $history, $metrics, $clock, $this->createMock(LoggerInterface::class));
        $called = false;
        $result = $adapter->aroundDispatch($this->createMock(Controller::class),
            function () use (&$called) { $called = true; }, $request);
        self::assertFalse($called);
        self::assertSame($response, $result);
    }
}
