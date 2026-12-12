<?php

declare(strict_types=1);

namespace MSS\Security\Block\Adminhtml\System\Config;

use Magento\Backend\Block\Template\Context;
use MSS\Security\Api\VersionStatusInterface;
use MSS\Security\Model\Version;

class ModuleInfo extends PresentationField
{
    protected $_template = 'MSS_Security::module-info.phtml';

    private VersionStatusInterface $versionStatus;

    public function __construct(Context $context, VersionStatusInterface $versionStatus, array $data = [])
    {
        parent::__construct($context, $data);
        $this->versionStatus = $versionStatus;
    }

    public function getInstalledVersion(): string
    {
        return Version::NUMBER;
    }

    public function getVersionStatus(): array
    {
        return $this->versionStatus->versionStatus();
    }
}
