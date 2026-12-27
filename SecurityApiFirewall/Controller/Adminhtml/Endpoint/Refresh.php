<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\Endpoint;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Data\Form\FormKey\Validator as FormKeyValidator;
use MSS\SecurityApiFirewall\Model\EndpointCatalog;
use MSS\SecurityApiFirewall\Model\RefreshFailureReporter;

class Refresh extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_SecurityApiFirewall::refresh';
    private EndpointCatalog $catalog;
    private FormKeyValidator $formKeyValidator;
    private RefreshFailureReporter $reporter;

    public function __construct(Action\Context $context, EndpointCatalog $catalog,
        FormKeyValidator $formKeyValidator, RefreshFailureReporter $reporter)
    {
        parent::__construct($context);
        $this->catalog = $catalog;
        $this->formKeyValidator = $formKeyValidator;
        $this->reporter = $reporter;
    }

    public function execute()
    {
        if (!$this->formKeyValidator->validate($this->getRequest())) {
            $this->messageManager->addErrorMessage(__('Invalid form key. Refresh was not performed.'));
            return $this->resultRedirectFactory->create()->setPath('mss_api_firewall/endpoint/index');
        }
        try {
            $result = $this->catalog->refresh();
            $this->messageManager->addSuccessMessage(__('Catalog refreshed: %1 routes, %2 changed, %3 stale.',
                $result['discovered'], $result['changed'], $result['stale']));
        } catch (\Throwable $exception) {
            $this->reporter->report($exception);
            $this->messageManager->addErrorMessage(__('Endpoint refresh failed. The existing catalog was preserved.'));
        }
        return $this->resultRedirectFactory->create()->setPath('mss_api_firewall/endpoint/index');
    }
}
