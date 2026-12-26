<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Limiter;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class RateLimitEngineTest extends TestCase
{
    public function testPriorEndpointDenyNeverConsumesBucket(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn(['/V1/test' => false]);
        $limiter = $this->createMock(Limiter::class);
        $limiter->expects(self::never())->method('evaluate');
        $decision = (new Engine($settings, $repository, $limiter))->evaluate(
            new RequestContext('rest', '/V1/test', 'GET'));
        self::assertSame('endpoint_disabled', $decision->reason());
    }

    public function testRateDenyRunsAfterPriorPolicies(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn([]);
        $repository->method('methodSnapshot')->willReturn([]);
        $repository->method('ipSnapshot')->willReturn([]);
        $repository->method('integrationSnapshot')->willReturn([]);
        $limiter = $this->createMock(Limiter::class);
        $limiter->method('evaluate')->willReturn(new Decision(false, 'rate_limit_exceeded', 429, 20));
        $decision = (new Engine($settings, $repository, $limiter))->evaluate(
            new RequestContext('rest', '/V1/test', 'GET'));
        self::assertSame(429, $decision->httpStatus());
        self::assertSame(20, $decision->retryAfter());
    }
}
