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
            ->onlyMethods(['snapshot', 'methodSnapshot'])->getMock();
        $repository->method('snapshot')->willReturn([]);
        $repository->method('methodSnapshot')->willReturn(['/V1/test|GET' => 'allow', '/V1/test|POST' => 'deny']);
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

    private function engine(bool $enabled, array $policies): Engine
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn($enabled);
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn($policies);
        return new Engine($settings, $repository);
    }
}
