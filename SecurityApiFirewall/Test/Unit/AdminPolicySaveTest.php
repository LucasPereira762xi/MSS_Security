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

    private function context(RequestInterface $request): Context
    {
        $redirect = $this->createMock(Redirect::class);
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
