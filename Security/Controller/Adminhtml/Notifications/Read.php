<?php
declare(strict_types=1);

namespace MSS\Security\Controller\Adminhtml\Notifications;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpPostActionInterface;
use MSS\Security\Model\RecordRepository;

class Read extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_Security::notifications';

    private RecordRepository $records;

    public function __construct(Action\Context $context, RecordRepository $records)
    {
        parent::__construct($context);
        $this->records = $records;
    }

    public function execute()
    {
        $id = filter_var($this->getRequest()->getParam('id'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if ($id && $this->records->markRead($id)) {
            $this->messageManager->addSuccessMessage(__('Notification marked as read.'));
        } else {
            $this->messageManager->addWarningMessage(__('Notification could not be marked as read.'));
        }
        return $this->resultRedirectFactory->create()->setPath('mss_security/notifications/index');
    }
}
