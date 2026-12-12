<?php
declare(strict_types=1);

namespace MSS\Security\Controller\Adminhtml\Overview;

use Magento\Backend\App\Action;
use Magento\Backend\Model\View\Result\ForwardFactory;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;
use MSS\Security\Model\Settings;

class Index extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_Security::overview';

    private PageFactory $pageFactory;
    private ForwardFactory $forwardFactory;
    private Settings $settings;

    public function __construct(Action\Context $context, PageFactory $pageFactory, ForwardFactory $forwardFactory, Settings $settings)
    {
        parent::__construct($context);
        $this->pageFactory = $pageFactory;
        $this->forwardFactory = $forwardFactory;
        $this->settings = $settings;
    }

    public function execute()
    {
        if (!$this->settings->isOverviewEnabled()) {
            return $this->forwardFactory->create()->forward('noroute');
        }
        $page = $this->pageFactory->create();
        $page->setActiveMenu('MSS_Security::overview_menu');
        $page->getConfig()->getTitle()->prepend(__('Security Overview'));
        return $page;
    }
}
