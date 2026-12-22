<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Backend\Model\View\Result\RedirectFactory;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\View\Result\PageFactory;
use MSS\SecurityApiFirewall\Controller\Adminhtml\Integration\Edit;
use PHPUnit\Framework\TestCase;

class IntegrationAdminTest extends TestCase
{
    public function testEditorUsesManageAclAndRejectsMissingRoute(): void
    {
        self::assertTrue(is_subclass_of(Edit::class, HttpGetActionInterface::class));
        self::assertSame('MSS_SecurityApiFirewall::manage', Edit::ADMIN_RESOURCE);

        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(static fn ($key) =>
            $key === 'integration_scope' ? 'method' : null);
        $redirect = $this->createMock(Redirect::class);
        $redirect->expects(self::once())->method('setPath')
            ->with('mss_api_firewall/endpoint/index')->willReturnSelf();
        $redirects = $this->createMock(RedirectFactory::class);
        $redirects->method('create')->willReturn($redirect);
        $context = $this->createMock(Context::class);
        $context->method('getRequest')->willReturn($request);
        $context->method('getResultRedirectFactory')->willReturn($redirects);
        $pages = $this->createMock(PageFactory::class);
        $pages->expects(self::never())->method('create');
        self::assertSame($redirect, (new Edit($context, $pages))->execute());
    }
}
