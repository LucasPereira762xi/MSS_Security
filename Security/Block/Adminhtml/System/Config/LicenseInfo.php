<?php

declare(strict_types=1);

namespace MSS\Security\Block\Adminhtml\System\Config;

use Magento\Backend\Block\Template\Context;
use MSS\Security\Api\LicenseStatusInterface;

class LicenseInfo extends PresentationField
{
    protected $_template = 'MSS_Security::license-info.phtml';

    private LicenseStatusInterface $licenseStatus;

    public function __construct(Context $context, LicenseStatusInterface $licenseStatus, array $data = [])
    {
        parent::__construct($context, $data);
        $this->licenseStatus = $licenseStatus;
    }

    public function getLicenseStatus(): array
    {
        return $this->licenseStatus->status();
    }
}
