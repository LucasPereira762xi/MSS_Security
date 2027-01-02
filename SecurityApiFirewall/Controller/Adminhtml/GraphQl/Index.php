<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\GraphQl;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;

class Index extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_SecurityApiFirewall::graphql_view';

    public function __construct(Action\Context $context, private PageFactory $pageFactory)
    {
        parent::__construct($context);
    }

    public function execute()
    {
        $page = $this->pageFactory->create();
        $page->setActiveMenu('MSS_SecurityApiFirewall::graphql');
        $page->getConfig()->getTitle()->prepend(__('API Firewall / GraphQL'));
        return $page;
    }
}
