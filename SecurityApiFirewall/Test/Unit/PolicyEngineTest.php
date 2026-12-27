<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class PolicyEngineTest extends TestCase
{
    public function testDisabledEndpointNeverInvokesService(): void
    {
        $engine = $this->engine(true, ['/V1/carts/:cartId' => false]);
        $serviceCalls = 0;
        $decision = $engine->evaluate(new RequestContext('rest', '/V1/carts/:cartId', 'GET'));
        if ($decision->isAllowed()) {
            ++$serviceCalls;
        }
        self::assertFalse($decision->isAllowed());
        self::assertSame('endpoint_disabled', $decision->reason());
        self::assertSame(403, $decision->httpStatus());
        self::assertSame(0, $serviceCalls);
    }

    public function testKillSwitchRestoresNativeBehavior(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(false);
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::never())->method('snapshot');
        self::assertTrue((new Engine($settings, $repository))->evaluate(
            new RequestContext('rest', '/V1/carts/:cartId', 'GET'))->isAllowed());
    }

    public function testStorePrefixAndPathParametersResolveSamePolicy(): void
    {
        $engine = $this->engine(true, ['/V1/carts/:cartId' => false]);
        $first = $engine->evaluate(new RequestContext('rest', '/V1/carts/:cartId', 'GET'));
        $second = $engine->evaluate(new RequestContext('rest', '/V1/carts/:cartId', 'POST'));
        self::assertFalse($first->isAllowed());
        self::assertFalse($second->isAllowed());
    }

    public function testAllowedEndpointDoesNotClaimNativeAcl(): void
    {
        $decision = $this->engine(true, [])->evaluate(new RequestContext('rest', '/V1/private', 'GET'));
        self::assertTrue($decision->isAllowed());
        self::assertSame('no_mss_veto', $decision->reason());
    }

    public function testGetAllowedPostDeniedOnSameTemplate(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $repository = $this->getMockBuilder(Repository::class)->disableOriginalConstructor()
            ->onlyMethods(['snapshot', 'methodSnapshot', 'ipSnapshot', 'integrationSnapshot'])->getMock();
        $repository->method('snapshot')->willReturn([]);
        $repository->method('methodSnapshot')->willReturn(['/V1/test|GET' => 'allow', '/V1/test|POST' => 'deny']);
        $repository->method('ipSnapshot')->willReturn([]);
        $repository->method('integrationSnapshot')->willReturn([]);
        $engine = new Engine($settings, $repository);

        self::assertTrue($engine->evaluate(new RequestContext('rest', '/V1/test', 'GET'))->isAllowed());
        $post = $engine->evaluate(new RequestContext('rest', '/V1/test', 'POST'));
        self::assertFalse($post->isAllowed());
        self::assertSame('method_disabled', $post->reason());
        self::assertSame(403, $post->httpStatus());
    }

    public function testMethodAllowCannotOverrideEndpointDeny(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $repository = $this->getMockBuilder(Repository::class)->disableOriginalConstructor()
            ->onlyMethods(['snapshot', 'methodSnapshot'])->getMock();
        $repository->method('snapshot')->willReturn(['/V1/test' => false]);
        $repository->expects(self::never())->method('methodSnapshot');
        $decision = (new Engine($settings, $repository))->evaluate(new RequestContext('rest', '/V1/test', 'GET'));
        self::assertSame('endpoint_disabled', $decision->reason());
    }

    public function testGuestDeniedOnAnonymousRoute(): void
    {
        $decision = $this->guestEngine(true)->evaluate(new RequestContext('rest', '/V1/guest-carts', 'POST', true, true));
        self::assertSame('guest_denied', $decision->reason());
        self::assertSame(403, $decision->httpStatus());
    }

    public function testCustomerOnAnonymousRouteNotTreatedAsGuest(): void
    {
        self::assertTrue($this->guestEngine(true)->evaluate(
            new RequestContext('rest', '/V1/guest-carts', 'POST', true, false))->isAllowed());
    }

    public function testSelfRouteRemainsProtected(): void
    {
        self::assertTrue($this->guestEngine(true)->evaluate(
            new RequestContext('rest', '/V1/carts/mine', 'GET', false, true))->isAllowed());
    }

    public function testExplicitGuestExceptionDoesNotOverrideEndpointDeny(): void
    {
        $decision = $this->guestEngine(true, ['/V1/guest-carts' => false],
            ['/V1/guest-carts|POST' => true])->evaluate(
                new RequestContext('rest', '/V1/guest-carts', 'POST', true, true));
        self::assertSame('endpoint_disabled', $decision->reason());
    }

    public function testExplicitGuestExceptionDoesNotOverrideMethodDeny(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $settings->method('isGuestDenied')->willReturn(true);
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn([]);
        $repository->method('methodSnapshot')->willReturn(['/V1/guest-carts|POST' => 'deny']);
        $repository->expects(self::never())->method('guestExceptionSnapshot');
        $decision = (new Engine($settings, $repository))->evaluate(
            new RequestContext('rest', '/V1/guest-carts', 'POST', true, true));
        self::assertSame('method_disabled', $decision->reason());
    }

    public function testGuestCheckoutAllowedByDefaultAndException(): void
    {
        $context = new RequestContext('rest', '/V1/guest-carts/:cartId/shipping-information', 'POST', true, true);
        self::assertTrue($this->guestEngine(false)->evaluate($context)->isAllowed());
        self::assertTrue($this->guestEngine(true, [],
            ['/V1/guest-carts/:cartId/shipping-information|POST' => true])->evaluate($context)->isAllowed());
    }

    private function guestEngine(bool $denyGuest, array $endpoints = [], array $exceptions = []): Engine
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $settings->method('isGuestDenied')->willReturn($denyGuest);
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn($endpoints);
        $repository->method('methodSnapshot')->willReturn([]);
        $repository->method('guestExceptionSnapshot')->willReturn($exceptions);
        return new Engine($settings, $repository);
    }

    private function engine(bool $enabled, array $policies): Engine
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn($enabled);
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn($policies);
        return new Engine($settings, $repository);
    }
}
