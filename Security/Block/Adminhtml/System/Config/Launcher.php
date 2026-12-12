<?php

declare(strict_types=1);

namespace MSS\Security\Block\Adminhtml\System\Config;

use Magento\Backend\Block\Template\Context;
use MSS\Security\Model\AppRegistry;

class Launcher extends PresentationField
{
    protected $_template = 'MSS_Security::launcher.phtml';

    private AppRegistry $registry;

    public function __construct(Context $context, AppRegistry $registry, array $data = [])
    {
        parent::__construct($context, $data);
        $this->registry = $registry;
    }

    public function getApps(): array
    {
        return $this->registry->getVisibleApps();
    }
}
