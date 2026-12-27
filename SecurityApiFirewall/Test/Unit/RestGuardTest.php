<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\Exception\AuthorizationException;
use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\Webapi\Exception as WebapiException;
use Magento\Framework\Webapi\Rest\Request;
use Magento\Webapi\Controller\Rest\RequestValidator;
use Magento\Webapi\Controller\Rest\Router;
use Magento\Webapi\Controller\Rest\Router\Route;
use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Plugin\Rest\Guard;
use MSS\SecurityApiFirewall\Model\BlockEventPublisher;
use MSS\SecurityApiFirewall\Model\Metrics\Trace;
use MSS\SecurityApiFirewall\Model\History\Recorder as HistoryRecorder;
use PHPUnit\Framework\TestCase;

class RestGuardTest extends TestCase
{
    public function testDeniedRequestIsRecordedOnceWithReason(): void
    {
        $history = $this->createMock(HistoryRecorder::class);
        $history->expects(self::once())->method('record')->with(
            self::callback(static fn ($context) => $context->template() === '/V1/carts/:cartId'),
            self::callback(static fn ($decision) => $decision->reason() === 'endpoint_disabled'),
            null
        );
        $guard = $this->guard(new Decision(false, 'endpoint_disabled', 403), true, false, $history);
        try {
            $guard->aroundValidate($this->createMock(RequestValidator::class), static function (): void {});
            self::fail('Denied request passed');
        } catch (WebapiException $exception) {
            self::assertSame(403, $exception->getHttpCode());
        }
    }

    public function testAllowedAndObservedRequestsNotInBlockedHistory(): void
    {
        $history = $this->createMock(HistoryRecorder::class);
        $history->expects(self::never())->method('record');
        $this->guard(new Decision(true, 'no_mss_veto', 0), true, false, $history)
            ->aroundValidate($this->createMock(RequestValidator::class), static function (): void {});
        $this->guard(new Decision(false, 'endpoint_disabled', 403), true, false, $history, true)
            ->aroundValidate($this->createMock(RequestValidator::class), static function (): void {});
    }

    public function testStorageFailureKeepsDeny(): void
    {
        $history = $this->createMock(HistoryRecorder::class);
        $history->method('record')->willThrowException(new \RuntimeException('storage unavailable'));
        $guard = $this->guard(new Decision(false, 'endpoint_disabled', 403), true, false, $history);
        $this->expectException(WebapiException::class);
        $guard->aroundValidate($this->createMock(RequestValidator::class), static function (): void {});
    }
    public function testObserveDoesNotBlockOrPublishMssDenial(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isObserve')->willReturn(true);
        $engine = $this->createMock(Engine::class);
        $engine->expects(self::once())->method('evaluate')
            ->with(self::anything(), true)->willReturn(new Decision(false, 'endpoint_disabled', 403));
        $router = $this->createMock(Router::class);
        $router->method('match')->willReturn(new Route('/V1/test'));
        $request = $this->createMock(Request::class);
        $request->method('getHttpMethod')->willReturn('GET');
        $events = $this->createMock(BlockEventPublisher::class);
        $events->expects(self::never())->method('publish');
        $trace = new Trace();
        $guard = new Guard($settings, $engine, $router, $request, $events,
            $this->createMock(UserContextInterface::class), $trace);
        self::assertSame('native', $guard->aroundValidate($this->createMock(RequestValidator::class),
            static fn () => 'native'));
        self::assertSame('would_block', $trace->result(false));
    }

    public function testObserveEvaluationFailurePreservesNativeSuccess(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isObserve')->willReturn(true);
        $engine = $this->createMock(Engine::class);
        $engine->method('evaluate')->willThrowException(new \RuntimeException('policy storage unavailable'));
        $router = $this->createMock(Router::class);
        $router->method('match')->willReturn(new Route('/V1/test'));
        $request = $this->createMock(Request::class);
        $request->method('getHttpMethod')->willReturn('GET');
        $guard = new Guard($settings, $engine, $router, $request,
            $this->createMock(BlockEventPublisher::class), $this->createMock(UserContextInterface::class),
            new Trace());
        self::assertSame('native', $guard->aroundValidate($this->createMock(RequestValidator::class),
            static fn () => 'native'));
    }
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
            self::assertSame('Forbidden', $exception->getMessage());
        }
        self::assertSame(0, $serviceCalls);
    }

    public function testInvalidTokenDoesNotBecomeTrusted(): void
    {
        $context = null;
        $engine = $this->createMock(Engine::class);
        $engine->method('evaluate')->willReturnCallback(static function ($value) use (&$context): Decision {
            $context = $value;
            return new Decision(false, 'guest_denied', 403);
        });
        $identity = $this->createMock(UserContextInterface::class);
        $identity->method('getUserType')->willReturn(UserContextInterface::USER_TYPE_GUEST);
        $identity->method('getUserId')->willReturn(0);
        $guard = $this->identityGuard($engine, $identity, ['anonymous']);
        try {
            $guard->aroundValidate($this->createMock(RequestValidator::class), static function (): void {});
            self::fail('Invalid token was trusted');
        } catch (WebapiException $exception) {
            self::assertSame(403, $exception->getHttpCode());
            self::assertSame('Forbidden', $exception->getMessage());
        }
        self::assertTrue($context->isAnonymousRoute());
        self::assertTrue($context->isGuestActor());
    }

    public function testCustomerOnAnonymousRouteNotTreatedAsGuest(): void
    {
        $engine = $this->createMock(Engine::class);
        $engine->method('evaluate')->willReturnCallback(static function ($context): Decision {
            self::assertTrue($context->isAnonymousRoute());
            self::assertFalse($context->isGuestActor());
            return new Decision(true, 'no_mss_veto', 0);
        });
        $identity = $this->createMock(UserContextInterface::class);
        $identity->method('getUserType')->willReturn(UserContextInterface::USER_TYPE_CUSTOMER);
        $identity->method('getUserId')->willReturn(42);
        $this->identityGuard($engine, $identity, ['anonymous'])->aroundValidate(
            $this->createMock(RequestValidator::class), static function (): void {});
    }

    public function testAuthenticatedIntegrationIdentityComesFromNativeContext(): void
    {
        $nativeValidated = false;
        $engine = $this->createMock(Engine::class);
        $engine->method('evaluate')->willReturnCallback(static function ($context) use (&$nativeValidated): Decision {
            self::assertTrue($nativeValidated);
            self::assertSame(UserContextInterface::USER_TYPE_INTEGRATION, $context->actorType());
            self::assertSame(7, $context->actorId());
            return new Decision(true, 'no_mss_veto', 0);
        });
        $identity = $this->createMock(UserContextInterface::class);
        $identity->method('getUserType')->willReturn(UserContextInterface::USER_TYPE_INTEGRATION);
        $identity->method('getUserId')->willReturn(7);
        $this->identityGuard($engine, $identity, ['anonymous'])->aroundValidate(
            $this->createMock(RequestValidator::class), static function () use (&$nativeValidated): void {
                $nativeValidated = true;
            });
    }

    public function testSelfRouteRemainsProtected(): void
    {
        $engine = $this->createMock(Engine::class);
        $engine->expects(self::never())->method('evaluate');
        $identity = $this->createMock(UserContextInterface::class);
        $identity->expects(self::never())->method('getUserType');
        $native = new AuthorizationException(__('Native ACL denied'));
        $this->expectExceptionObject($native);
        $this->identityGuard($engine, $identity, ['self'])->aroundValidate(
            $this->createMock(RequestValidator::class), static function () use ($native): void { throw $native; });
    }

    public function testIpDeniedBeforeServiceAndSpoofedHeaderIgnored(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $settings->method('trustedProxyNetworks')->willReturn('10.0.0.0/8');
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn([]);
        $repository->method('methodSnapshot')->willReturn([]);
        $repository->method('ipSnapshot')->willReturn(['global' => ['192.0.2.0/24']]);
        $request = $this->createMock(Request::class);
        $request->method('getHttpMethod')->willReturn('GET');
        $request->method('getServer')->willReturnCallback(static function ($key) {
            return ['REMOTE_ADDR' => '198.51.100.9', 'HTTP_X_FORWARDED_FOR' => '192.0.2.8'][$key] ?? null;
        });
        $router = $this->createMock(Router::class);
        $router->method('match')->willReturn(new Route('/V1/test'));
        $guard = new Guard($settings, new Engine($settings, $repository), $router, $request,
            $this->createMock(BlockEventPublisher::class), $this->createMock(UserContextInterface::class));
        $serviceCalls = 0;
        try {
            $guard->aroundValidate($this->createMock(RequestValidator::class), static function (): void {});
            ++$serviceCalls;
            self::fail('Spoofed header reached the service');
        } catch (WebapiException $exception) {
            self::assertSame(403, $exception->getHttpCode());
        }
        self::assertSame(0, $serviceCalls);
    }

    private function identityGuard(Engine $engine, UserContextInterface $identity, array $resources): Guard
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $settings->method('isGuestDenied')->willReturn(true);
        $route = new Route('/V1/guest-carts');
        $route->setAclResources($resources);
        $router = $this->createMock(Router::class);
        $router->method('match')->willReturn($route);
        $request = $this->createMock(Request::class);
        $request->method('getHttpMethod')->willReturn('POST');
        return new Guard($settings, $engine, $router, $request,
            $this->createMock(BlockEventPublisher::class), $identity);
    }

    private function guard(Decision $decision, bool $enabled = true, bool $publisherFails = false,
        ?HistoryRecorder $history = null, bool $observe = false): Guard
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn($enabled);
        $settings->method('isObserve')->willReturn($observe);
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
        return new Guard($settings, $engine, $router, $request, $events,
            $this->createMock(UserContextInterface::class), null, $history);
    }
}
