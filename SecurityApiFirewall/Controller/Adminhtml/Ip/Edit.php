<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\Ip;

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
        $type = $this->getRequest()->getParam('type', 'policy');
        $scope = $this->getRequest()->getParam('ip_scope', 'global');
        $template = $this->getRequest()->getParam('template');
        $method = $this->getRequest()->getParam('method');
        if (!in_array($type, ['policy', 'proxy', 'test'], true)
            || !in_array($scope, ['global', 'endpoint', 'method'], true)
            || ($scope !== 'global' && (!is_string($template) || $template === ''))
            || ($scope === 'method' && (!is_string($method) || $method === ''))
            || ($scope === 'global' && ($template !== null || $method !== null))) {
            return $this->resultRedirectFactory->create()->setPath('mss_api_firewall/endpoint/index');
        }

        // A UI Component form needs a stable record key for its data provider.
        $this->getRequest()->setParams(['id' => 1]);
        $page = $this->pageFactory->create();
        $page->setActiveMenu('MSS_SecurityApiFirewall::endpoints');
        $title = $type === 'proxy' ? __('Trusted proxies')
            : ($type === 'test' ? __('Test IP allowlists') : __('IP allowlist'));
        $page->getConfig()->getTitle()->prepend($title);
        return $page;
    }
}
