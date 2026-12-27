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
use MSS\SecurityApiFirewall\Controller\Adminhtml\Rate\Edit;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Ui\DataProvider\RateForm;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

class RateAdminTest extends TestCase
{
    public function testMethodFormLoadsApplicableRule(): void
    {
        $rules = $this->createMock(RuleRepository::class);
        $rules->method('snapshot')->willReturn([
            'global' => ['max_requests' => 100, 'window_seconds' => 60],
            '/V1/test|GET' => ['max_requests' => 3, 'window_seconds' => 60],
        ]);
        $request = $this->request(['rate_scope' => 'method', 'template' => '/V1/test', 'method' => 'GET']);
        $form = new RateForm('rate_form', 'id', 'id', $request, $rules);
        self::assertSame([1 => ['scope' => 'rate_policy', 'rate_scope' => 'method',
            'template' => '/V1/test', 'method' => 'GET', 'enabled' => '1',
            'max_requests' => 3, 'window_seconds' => 60]], $form->getData());
    }

    public function testSaveRequiresPostFormKeyAndManageAcl(): void
    {
        self::assertTrue(is_subclass_of(Save::class, HttpPostActionInterface::class));
        self::assertSame('MSS_SecurityApiFirewall::manage', Save::ADMIN_RESOURCE);
        self::assertSame('MSS_SecurityApiFirewall::manage', Edit::ADMIN_RESOURCE);
        $rules = $this->createMock(RuleRepository::class);
        $rules->expects(self::once())->method('setRule')->with('method', '/V1/test', 'GET', 3, 60, null);
        $request = $this->request(['scope' => 'rate_policy', 'rate_scope' => 'method',
            'template' => '/V1/test', 'method' => 'GET', 'enabled' => '1',
            'max_requests' => '3', 'window_seconds' => '60']);
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        $this->save($request, $validator, $rules)->execute();
    }

    public function testInvalidFormKeyNeverChangesRatePolicy(): void
    {
        $rules = $this->createMock(RuleRepository::class);
        $rules->expects(self::never())->method('setRule');
        $validator = $this->createMock(FormKeyValidator::class);
        $validator->method('validate')->willReturn(false);
        $this->save($this->request(['scope' => 'rate_policy']), $validator, $rules)->execute();
    }

    private function request(array $params): RequestInterface
    {
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(
            static fn ($key, $default = null) => $params[$key] ?? $default);
        return $request;
    }

    private function save(RequestInterface $request, FormKeyValidator $validator, RuleRepository $rules): Save
    {
        $redirect = $this->createMock(Redirect::class);
        $redirect->method('setPath')->willReturnSelf();
        $factory = $this->createMock(RedirectFactory::class);
        $factory->method('create')->willReturn($redirect);
        $context = $this->createMock(Context::class);
        $context->method('getRequest')->willReturn($request);
        $context->method('getResultRedirectFactory')->willReturn($factory);
        $context->method('getMessageManager')->willReturn($this->createMock(ManagerInterface::class));
        return new Save($context, $validator, $this->createMock(Repository::class),
            $this->createMock(Settings::class), $this->createMock(RecordPublisherInterface::class),
            new NullLogger(), $this->createMock(AuthSession::class), $rules);
    }
}
