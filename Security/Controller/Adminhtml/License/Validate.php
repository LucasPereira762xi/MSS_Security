<?php
declare(strict_types=1);

namespace MSS\Security\Controller\Adminhtml\License;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpPostActionInterface;
use MSS\Security\Model\License\LicenseManager;

class Validate extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_Security::config';

    private LicenseManager $licenseManager;

    public function __construct(Action\Context $context, LicenseManager $licenseManager)
    {
        parent::__construct($context);
        $this->licenseManager = $licenseManager;
    }

    public function execute()
    {
        $status = $this->licenseManager->refresh()['status'];
        if ($status === 'valid') {
            $this->messageManager->addSuccessMessage(__('License validated.'));
        } elseif ($status === 'not_configured') {
            $this->messageManager->addWarningMessage(__('Save a license key before validation.'));
        } else {
            $this->messageManager->addWarningMessage(__('License invalid. MSS remains active.'));
        }
        return $this->resultRedirectFactory->create()->setPath('adminhtml/system_config/edit', ['section' => 'mss_general']);
    }
}
