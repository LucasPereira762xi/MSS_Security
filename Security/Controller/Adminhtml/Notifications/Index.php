<?php
declare(strict_types=1);

namespace MSS\Security\Controller\Adminhtml\Notifications;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;

class Index extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_Security::notifications';

    private PageFactory $pageFactory;

    public function __construct(Action\Context $context, PageFactory $pageFactory)
    {
        parent::__construct($context);
        $this->pageFactory = $pageFactory;
    }

    public function execute()
    {
        $page = $this->pageFactory->create();
        $page->setActiveMenu('MSS_Security::notifications_menu');
        $page->getConfig()->getTitle()->prepend(__('Notifications'));
        return $page;
    }
}
