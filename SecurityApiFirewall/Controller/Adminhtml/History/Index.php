<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\History;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;

class Index extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_SecurityApiFirewall::history';

    public function __construct(Action\Context $context, private PageFactory $pageFactory)
    {
        parent::__construct($context);
    }

    public function execute()
    {
        $page = $this->pageFactory->create();
        $page->setActiveMenu('MSS_SecurityApiFirewall::history');
        $page->getConfig()->getTitle()->prepend(__('API Firewall / Blocked Requests'));
        return $page;
    }
}
