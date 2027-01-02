<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Authorization\Model\UserContextInterface;
use MSS\SecurityApiFirewall\Model\GraphQl\Guard;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository;
use MSS\SecurityApiFirewall\Model\Policy\Repository as RestRepository;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\RateLimit\Limiter;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class GraphQlGuardTest extends TestCase
{
    private function context(?int $type = null, ?int $id = null): RequestContext
    {
        return new RequestContext('graphql', '/graphql', 'POST', false, $type === null,
            '192.0.2.5', null, $type, $id);
    }

    public function testDisabledGraphQlControlsNeverVeto(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(false);
        $repository = $this->createMock(PolicyRepository::class);
        $repository->expects(self::never())->method('snapshot');
        [$decision] = (new Guard($settings, $repository, $this->createMock(RestRepository::class),
            $this->createMock(Limiter::class)))->evaluate(['fields' => ['Query.products']], $this->context());
        self::assertTrue($decision->isAllowed());
    }

    public function testDeniedFieldAndTransportBlockWholeOperation(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(true);
        $repository = $this->createMock(PolicyRepository::class);
        $repository->method('snapshot')->willReturn(['Query.products' => ['is_enabled' => false]]);
        $guard = new Guard($settings, $repository, $this->createMock(RestRepository::class),
            $this->createMock(Limiter::class));
        [$decision, $context] = $guard->evaluate(['fields' => ['Query.customer', 'Query.products']], $this->context());
        self::assertFalse($decision->isAllowed());
        self::assertSame('graphql_field_disabled', $decision->reason());
        self::assertSame('/graphql/Query.products', $context->template());
    }

    public function testGuestAndCustomerIdentityAreDifferent(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(true);
        $repository = $this->createMock(PolicyRepository::class);
        $repository->method('snapshot')->willReturn(['Query.products' => ['is_enabled' => true, 'deny_guest' => true]]);
        $guard = new Guard($settings, $repository, $this->createMock(RestRepository::class),
            $this->createMock(Limiter::class));
        [$guest] = $guard->evaluate(['fields' => ['Query.products']], $this->context());
        [$customer] = $guard->evaluate(['fields' => ['Query.products']],
            $this->context(UserContextInterface::USER_TYPE_CUSTOMER, 7));
        self::assertSame('graphql_guest_denied', $guest->reason());
        self::assertTrue($customer->isAllowed());
    }

    public function testGlobalGuestDenyCoversTypenameOnlyOperation(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(true);
        $settings->method('isGraphQlGuestDenied')->willReturn(true);
        $repository = $this->createMock(PolicyRepository::class);
        $repository->expects(self::never())->method('snapshot');
        $guard = new Guard($settings, $repository, $this->createMock(RestRepository::class),
            $this->createMock(Limiter::class));
        [$decision] = $guard->evaluate(['fields' => []], $this->context());
        self::assertSame('graphql_guest_denied', $decision->reason());
    }

    public function testIpAllowlistRejectsAnUnlistedPeer(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(true);
        $settings->method('trustedProxyNetworks')->willReturn('');
        $repository = $this->createMock(PolicyRepository::class);
        $repository->method('snapshot')->willReturn(['Query.products' => [
            'is_enabled' => true, 'networks' => ['203.0.113.0/24'],
        ]]);
        [$decision] = (new Guard($settings, $repository, $this->createMock(RestRepository::class),
            $this->createMock(Limiter::class)))->evaluate(['fields' => ['Query.products']], $this->context());
        self::assertSame('graphql_ip_not_allowed', $decision->reason());
    }

    public function testRepeatedRootFieldChargesItsRateRuleOnlyOnce(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isGraphQlEnabled')->willReturn(true);
        $repository = $this->createMock(PolicyRepository::class);
        $repository->method('snapshot')->willReturn(['Query.products' => [
            'is_enabled' => true, 'max_requests' => 1, 'window_seconds' => 60,
        ]]);
        $limiter = $this->createMock(Limiter::class);
        $limiter->expects(self::once())->method('evaluateRules')->with(
            self::anything(), ['graphql:Query.products' => ['max_requests' => 1, 'window_seconds' => 60]],
            ['graphql:Query.products'], false)->willReturn(new \MSS\SecurityApiFirewall\Model\Policy\Decision(
                false, 'rate_limit_exceeded', 429, 30));
        [$decision] = (new Guard($settings, $repository, $this->createMock(RestRepository::class), $limiter))
            ->evaluate(['fields' => ['Query.products', 'Query.products']], $this->context());
        self::assertSame(429, $decision->httpStatus());
        self::assertSame(30, $decision->retryAfter());
    }
}
