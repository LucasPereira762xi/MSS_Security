<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\CacheInterface;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\RateLimit\Counter;
use MSS\SecurityApiFirewall\Model\RateLimit\Limiter;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Psr\Log\LoggerInterface;

class RateLimiterTest extends TestCase
{
    public function testFirstThreeAllowedThen429AndWindowResets(): void
    {
        $now = 120;
        $counts = [];
        $limiter = $this->limiter(['global' => ['max_requests' => 3, 'window_seconds' => 60]], $now, $counts);
        $request = $this->request('/V1/test', 7);
        self::assertNull($limiter->evaluate($request));
        self::assertNull($limiter->evaluate($request));
        self::assertNull($limiter->evaluate($request));
        $denied = $limiter->evaluate($request);
        self::assertSame('rate_limit_exceeded', $denied->reason());
        self::assertSame(429, $denied->httpStatus());
        self::assertSame(60, $denied->retryAfter());
        $now = 180;
        self::assertNull($limiter->evaluate($request));
    }

    public function testActorsAndEndpointBucketsAreIndependent(): void
    {
        $now = 120;
        $counts = [];
        $limiter = $this->limiter(['/V1/test|*' => ['max_requests' => 1, 'window_seconds' => 60]], $now, $counts);
        self::assertNull($limiter->evaluate($this->request('/V1/test', 7)));
        self::assertNull($limiter->evaluate($this->request('/V1/test', 8)));
        self::assertNull($limiter->evaluate($this->request('/V1/other', 7)));
        self::assertSame(429, $limiter->evaluate($this->request('/V1/test', 7))->httpStatus());
    }

    public function testGlobalAndMethodLimitsBothApply(): void
    {
        $now = 120;
        $counts = [];
        $limiter = $this->limiter([
            'global' => ['max_requests' => 3, 'window_seconds' => 60],
            '/V1/test|GET' => ['max_requests' => 1, 'window_seconds' => 60],
        ], $now, $counts);
        self::assertNull($limiter->evaluate($this->request('/V1/test', 7)));
        self::assertSame(429, $limiter->evaluate($this->request('/V1/test', 7))->httpStatus());
        self::assertNull($limiter->evaluate($this->request('/V1/other', 7)));
        self::assertSame(429, $limiter->evaluate($this->request('/V1/other', 7))->httpStatus());
    }

    public function testCounterFailureDoesNotDenyRequest(): void
    {
        $now = 120;
        $rules = $this->createMock(RuleRepository::class);
        $rules->method('snapshot')->willReturn(['global' => ['max_requests' => 1, 'window_seconds' => 60]]);
        $counter = $this->createMock(Counter::class);
        $counter->method('increment')->willThrowException(new \RuntimeException('database unavailable'));
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn($now);
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturn(false);
        $publisher = $this->createMock(RecordPublisherInterface::class);
        $publisher->expects(self::once())->method('publishEvent');
        $limiter = new Limiter($rules, $counter, $clock, $this->createMock(Settings::class),
            $cache, $publisher, new NullLogger());
        self::assertNull($limiter->evaluate($this->request('/V1/test', 7)));
    }

    public function testLoggerFailureDoesNotDenyRequest(): void
    {
        $rules = $this->createMock(RuleRepository::class);
        $rules->method('snapshot')->willReturn(['global' => ['max_requests' => 1, 'window_seconds' => 60]]);
        $counter = $this->createMock(Counter::class);
        $counter->method('increment')->willThrowException(new \RuntimeException('database unavailable'));
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(120);
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturn(false);
        $cache->method('save')->willReturn(true);
        $logger = $this->createMock(LoggerInterface::class);
        $logger->method('warning')->willThrowException(new \RuntimeException('logger unavailable'));

        $limiter = new Limiter($rules, $counter, $clock, $this->createMock(Settings::class),
            $cache, $this->createMock(RecordPublisherInterface::class), $logger);
        self::assertNull($limiter->evaluate($this->request('/V1/test', 7)));
    }

    public function testGuestCannotChangeBucketWithForgedForwardedHeader(): void
    {
        $now = 120;
        $counts = [];
        $limiter = $this->limiter(['global' => ['max_requests' => 1, 'window_seconds' => 60]], $now, $counts);
        $first = new RequestContext('rest', '/V1/test', 'GET', true, true,
            '198.51.100.9', '192.0.2.8', UserContextInterface::USER_TYPE_GUEST, 0);
        $second = new RequestContext('rest', '/V1/test', 'GET', true, true,
            '198.51.100.9', '203.0.113.7', UserContextInterface::USER_TYPE_GUEST, 0);
        self::assertNull($limiter->evaluate($first));
        self::assertSame(429, $limiter->evaluate($second)->httpStatus());
    }

    public function testGuestBucketsUseIpEvenIfContextContainsNumericId(): void
    {
        $now = 120;
        $counts = [];
        $limiter = $this->limiter(['global' => ['max_requests' => 1, 'window_seconds' => 60]], $now, $counts);
        $first = new RequestContext('rest', '/V1/test', 'GET', true, true,
            '198.51.100.9', null, UserContextInterface::USER_TYPE_GUEST, 7);
        $second = new RequestContext('rest', '/V1/test', 'GET', true, true,
            '203.0.113.7', null, UserContextInterface::USER_TYPE_GUEST, 7);
        self::assertNull($limiter->evaluate($first));
        self::assertNull($limiter->evaluate($second));
    }

    public function testChangingWindowDurationStartsIndependentBucket(): void
    {
        $now = 120;
        $counts = [];
        $short = $this->limiter(['global' => ['max_requests' => 1, 'window_seconds' => 60]], $now, $counts);
        $long = $this->limiter(['global' => ['max_requests' => 1, 'window_seconds' => 120]], $now, $counts);
        $request = $this->request('/V1/test', 7);
        self::assertNull($short->evaluate($request));
        self::assertNull($long->evaluate($request));
    }

    public function testObserveBucketDoesNotConsumeEnforcementQuota(): void
    {
        $now = 120;
        $counts = [];
        $limiter = $this->limiter(['global' => ['max_requests' => 1, 'window_seconds' => 60]], $now, $counts);
        $request = $this->request('/V1/test', 7);
        self::assertNull($limiter->evaluate($request, true));
        self::assertSame(429, $limiter->evaluate($request, true)->httpStatus());
        self::assertNull($limiter->evaluate($request));
    }

    private function request(string $template, int $id): RequestContext
    {
        return new RequestContext('rest', $template, 'GET', false, false, null, null,
            UserContextInterface::USER_TYPE_CUSTOMER, $id);
    }

    private function limiter(array $snapshot, int &$now, array &$counts): Limiter
    {
        $rules = $this->createMock(RuleRepository::class);
        $rules->method('snapshot')->willReturn($snapshot);
        $counter = $this->createMock(Counter::class);
        $counter->method('increment')->willReturnCallback(static function (string $key, int $start) use (&$counts): int {
            return $counts[$key . '|' . $start] = ($counts[$key . '|' . $start] ?? 0) + 1;
        });
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturnCallback(static function () use (&$now): int { return $now; });
        return new Limiter($rules, $counter, $clock, $this->createMock(Settings::class),
            $this->createMock(CacheInterface::class), $this->createMock(RecordPublisherInterface::class),
            new NullLogger());
    }
}
