<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\Rate;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;

class Edit extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_SecurityApiFirewall::manage';

    public function __construct(Action\Context $context, private PageFactory $pageFactory)
    {
        parent::__construct($context);
    }

    public function execute()
    {
        $scope = $this->getRequest()->getParam('rate_scope', 'global');
        $template = $this->getRequest()->getParam('template');
        $method = $this->getRequest()->getParam('method');
        if (!in_array($scope, ['global', 'endpoint', 'method'], true)
            || ($scope === 'global' && ($template !== null || $method !== null))
            || ($scope !== 'global' && (!is_string($template) || $template === ''))
            || ($scope === 'method' && (!is_string($method) || $method === ''))
            || ($scope === 'endpoint' && $method !== null)) {
            return $this->resultRedirectFactory->create()->setPath('mss_api_firewall/endpoint/index');
        }
        $this->getRequest()->setParams(['id' => 1]);
        $page = $this->pageFactory->create();
        $page->setActiveMenu('MSS_SecurityApiFirewall::endpoints');
        $page->getConfig()->getTitle()->prepend(__('Rate limit policy'));
        return $page;
    }
}
