<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\Exception\AuthorizationException;
use Magento\Framework\Webapi\Exception as WebapiException;
use Magento\Framework\Webapi\Rest\Request;
use Magento\Webapi\Controller\Rest\RequestValidator;
use Magento\Webapi\Controller\Rest\Router;
use Magento\Webapi\Controller\Rest\Router\Route;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Plugin\Rest\Guard;
use MSS\SecurityApiFirewall\Model\BlockEventPublisher;
use PHPUnit\Framework\TestCase;

class RestGuardTest extends TestCase
{
    public function testDisabledEndpointNeverInvokesService(): void
    {
        $guard = $this->guard(new Decision(false, 'endpoint_disabled', 403));
        $validated = false;
        $serviceCalls = 0;
        try {
            $guard->aroundValidate($this->createMock(RequestValidator::class), static function () use (&$validated): void {
                $validated = true;
            });
            ++$serviceCalls;
            self::fail('Denied request reached the service');
        } catch (WebapiException $exception) {
            self::assertSame(403, $exception->getHttpCode());
        }
        self::assertTrue($validated);
        self::assertSame(0, $serviceCalls);
    }

    public function testEnabledEndpointStillUsesNativeAcl(): void
    {
        $guard = $this->guard(new Decision(true, 'no_mss_veto', 0));
        $native = new AuthorizationException(__('Native ACL denied'));
        $this->expectExceptionObject($native);
        $guard->aroundValidate($this->createMock(RequestValidator::class), static function () use ($native): void {
            throw $native;
        });
    }

    public function testMagentoNative404IsPreserved(): void
    {
        $guard = $this->guard(new Decision(true, 'no_mss_veto', 0));
        $native = new WebapiException(__('No route'), 0, WebapiException::HTTP_NOT_FOUND);
        $this->expectExceptionObject($native);
        $guard->aroundValidate($this->createMock(RequestValidator::class), static function () use ($native): void {
            throw $native;
        });
    }

    public function testPublisherFailureDoesNotPermitDeniedRequest(): void
    {
        $guard = $this->guard(new Decision(false, 'endpoint_disabled', 403), true, true);
        $this->expectException(WebapiException::class);
        $this->expectExceptionCode(0);
        $guard->aroundValidate($this->createMock(RequestValidator::class), static function (): void {});
    }

    public function testMethodDenyReturnsMethodMessageBeforeService(): void
    {
        $guard = $this->guard(new Decision(false, 'method_disabled', 403));
        $serviceCalls = 0;
        try {
            $guard->aroundValidate($this->createMock(RequestValidator::class), static function (): void {});
            ++$serviceCalls;
            self::fail('Denied method reached the service');
        } catch (WebapiException $exception) {
            self::assertSame(403, $exception->getHttpCode());
            self::assertSame('This API method is disabled.', $exception->getMessage());
        }
        self::assertSame(0, $serviceCalls);
    }

    private function guard(Decision $decision, bool $enabled = true, bool $publisherFails = false): Guard
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn($enabled);
        $engine = $this->createMock(Engine::class);
        $engine->method('evaluate')->willReturn($decision);
        $request = $this->createMock(Request::class);
        $request->method('getHttpMethod')->willReturn('GET');
        $router = $this->createMock(Router::class);
        $router->method('match')->willReturn(new Route('/V1/carts/:cartId'));
        $events = $this->createMock(BlockEventPublisher::class);
        if ($publisherFails) {
            $events->method('publish')->willThrowException(new \RuntimeException('event sink unavailable'));
        }
        return new Guard($settings, $engine, $router, $request, $events);
    }
}
