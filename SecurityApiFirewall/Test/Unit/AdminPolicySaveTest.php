<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Backend\Model\View\Result\RedirectFactory;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Data\Form\FormKey\Validator as FormKeyValidator;
use Magento\Framework\Message\ManagerInterface;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Controller\Adminhtml\Policy\Save;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class AdminPolicySaveTest extends TestCase
{
    public function testMethodPolicyRequiresPostFormKeyAndManageAcl(): void
    {
        self::assertTrue(is_subclass_of(Save::class, HttpPostActionInterface::class));
        self::assertSame('MSS_SecurityApiFirewall::manage', Save::ADMIN_RESOURCE);

        $repository = $this->createMock(Repository::class);
        $repository->expects(self::once())->method('setMethodPolicy')
            ->with('/V1/guest-carts/:cartId/items', 'POST', 'deny', null);
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnMap([
            ['scope', null, 'method'], ['template', null, '/V1/guest-carts/:cartId/items'],
            ['method', null, 'POST'], ['state', null, 'deny'], ['enabled', null, null],
        ]);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        $context = $this->context($request);
        $action = new Save($context, $validator, $repository, $this->createMock(Settings::class),
            $this->createMock(RecordPublisherInterface::class), new NullLogger(),
            $this->createMock(AuthSession::class));
        $action->execute();
    }

    public function testInvalidFormKeyCannotChangeMethodPolicy(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::never())->method('setMethodPolicy');
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(false);
        $action = new Save($this->context($this->createMock(RequestInterface::class)), $validator,
            $repository, $this->createMock(Settings::class),
            $this->createMock(RecordPublisherInterface::class), new NullLogger(),
            $this->createMock(AuthSession::class));
        $action->execute();
    }

    public function testGuestExceptionUsesValidatedAdminPost(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::once())->method('setGuestException')
            ->with('/V1/guest-carts/:cartId/totals', 'GET', true, null);
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnMap([
            ['scope', null, 'guest_exception'], ['enabled', null, '1'],
            ['template', null, '/V1/guest-carts/:cartId/totals'], ['method', null, 'GET'],
        ]);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        (new Save($this->context($request), $validator, $repository, $this->createMock(Settings::class),
            $this->createMock(RecordPublisherInterface::class), new NullLogger(),
            $this->createMock(AuthSession::class)))->execute();
    }

    public function testGuestGlobalSwitchUsesValidatedAdminPost(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->expects(self::once())->method('setGuestDenied')->with(true);
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnMap([
            ['scope', null, 'guest_global'], ['enabled', null, '1'],
        ]);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        (new Save($this->context($request), $validator, $this->createMock(Repository::class), $settings,
            $this->createMock(RecordPublisherInterface::class), new NullLogger(),
            $this->createMock(AuthSession::class)))->execute();
    }

    public function testIpPolicyUsesValidatedAdminPost(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::once())->method('setIpPolicy')
            ->with('method', '/V1/test', 'GET', 'allowlist', '192.0.2.0/24', null);
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnMap([
            ['scope', null, 'ip_policy'], ['ip_scope', null, 'method'],
            ['template', null, '/V1/test'], ['method', null, 'GET'],
            ['mode', null, 'allowlist'], ['networks', null, '192.0.2.0/24'],
        ]);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        (new Save($this->context($request), $validator, $repository, $this->createMock(Settings::class),
            $this->createMock(RecordPublisherInterface::class), new NullLogger(),
            $this->createMock(AuthSession::class)))->execute();
    }

    public function testUiFormGlobalPolicyNormalizesEmptyContextAndReturnsToEditor(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::once())->method('setIpPolicy')
            ->with('global', null, null, 'allowlist', '192.0.2.8', null);
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnMap([
            ['scope', null, 'ip_policy'], ['ip_scope', null, 'global'],
            ['template', null, ''], ['method', null, ''],
            ['mode', null, 'allowlist'], ['networks', null, '192.0.2.8'],
        ]);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        $redirect = $this->createMock(Redirect::class);
        $redirect->expects(self::once())->method('setPath')
            ->with('mss_api_firewall/ip/edit', ['type' => 'policy', 'ip_scope' => 'global'])
            ->willReturnSelf();
        (new Save($this->context($request, $redirect), $validator, $repository,
            $this->createMock(Settings::class), $this->createMock(RecordPublisherInterface::class),
            new NullLogger(), $this->createMock(AuthSession::class)))->execute();
    }

    public function testProxyConfigurationUsesValidatedAdminPost(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->expects(self::once())->method('setTrustedProxyNetworks')->with('10.0.0.0/8');
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnMap([
            ['scope', null, 'ip_proxy'], ['networks', null, '10.0.0.0/8'],
        ]);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        (new Save($this->context($request), $validator, $this->createMock(Repository::class), $settings,
            $this->createMock(RecordPublisherInterface::class), new NullLogger(),
            $this->createMock(AuthSession::class)))->execute();
    }

    public function testIpPreviewDoesNotChangePolicy(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::once())->method('testIp')
            ->with('192.0.2.8', '/V1/test', 'GET')->willReturn(true);
        $repository->expects(self::never())->method('setIpPolicy');
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnMap([
            ['scope', null, 'ip_test'], ['ip_address', null, '192.0.2.8'],
            ['template', null, '/V1/test'], ['method', null, 'GET'],
        ]);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        (new Save($this->context($request), $validator, $repository, $this->createMock(Settings::class),
            $this->createMock(RecordPublisherInterface::class), new NullLogger(),
            $this->createMock(AuthSession::class)))->execute();
    }

    public function testIntegrationPolicyUsesValidatedAdminPost(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::once())->method('setIntegrationPolicy')
            ->with('method', '/V1/test', 'GET', 'allowlist', [7, 9], true, null);
        $params = ['scope' => 'integration_policy', 'integration_scope' => 'method',
            'template' => '/V1/test', 'method' => 'GET', 'mode' => 'allowlist',
            'integration_ids' => ['7', '9'], 'integration_only' => '1'];
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(
            static fn ($key, $default = null) => $params[$key] ?? $default);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        $redirect = $this->createMock(Redirect::class);
        $redirect->expects(self::once())->method('setPath')
            ->with('mss_api_firewall/integration/edit',
                ['integration_scope' => 'method', 'template' => '/V1/test', 'method' => 'GET'])
            ->willReturnSelf();
        (new Save($this->context($request, $redirect), $validator, $repository,
            $this->createMock(Settings::class), $this->createMock(RecordPublisherInterface::class),
            new NullLogger(), $this->createMock(AuthSession::class)))->execute();
    }

    public function testInvalidFormKeyCannotChangeIntegrationPolicy(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::never())->method('setIntegrationPolicy');
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(
            static fn ($key, $default = null) => $key === 'scope' ? 'integration_policy' : $default);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(false);
        (new Save($this->context($request), $validator, $repository,
            $this->createMock(Settings::class), $this->createMock(RecordPublisherInterface::class),
            new NullLogger(), $this->createMock(AuthSession::class)))->execute();
    }

    public function testAnyIntegrationModeClearsStaleSelection(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::once())->method('setIntegrationPolicy')
            ->with('endpoint', '/V1/test', null, 'any', [], false, null);
        $params = ['scope' => 'integration_policy', 'integration_scope' => 'endpoint',
            'template' => '/V1/test', 'method' => '', 'mode' => 'any',
            'integration_ids' => [7], 'integration_only' => 0];
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(
            static fn ($key, $default = null) => $params[$key] ?? $default);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        (new Save($this->context($request), $validator, $repository,
            $this->createMock(Settings::class), $this->createMock(RecordPublisherInterface::class),
            new NullLogger(), $this->createMock(AuthSession::class)))->execute();
    }

    private function context(RequestInterface $request, ?Redirect $redirect = null): Context
    {
        $redirect = $redirect ?? $this->createMock(Redirect::class);
        $redirect->method('setPath')->willReturnSelf();
        $factory = $this->createMock(RedirectFactory::class);
        $factory->method('create')->willReturn($redirect);
        $context = $this->createMock(Context::class);
        $context->method('getRequest')->willReturn($request);
        $context->method('getResultRedirectFactory')->willReturn($factory);
        $context->method('getMessageManager')->willReturn($this->createMock(ManagerInterface::class));
        return $context;
    }
}
