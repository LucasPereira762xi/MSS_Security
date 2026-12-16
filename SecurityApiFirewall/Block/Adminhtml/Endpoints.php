<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Block\Adminhtml;

use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Data\Form\FormKey;
use Magento\Framework\View\Element\Template;
use MSS\SecurityApiFirewall\Model\Settings;

class Endpoints extends Template
{
    private AuthorizationInterface $authorization;
    private FormKey $formKey;
    private Settings $settings;

    public function __construct(Template\Context $context, AuthorizationInterface $authorization,
        FormKey $formKey, Settings $settings,
        array $data = [])
    {
        parent::__construct($context, $data);
        $this->authorization = $authorization;
        $this->formKey = $formKey;
        $this->settings = $settings;
    }

    public function canRefresh(): bool
    {
        return $this->authorization->isAllowed('MSS_SecurityApiFirewall::refresh');
    }

    public function canManage(): bool
    {
        return $this->authorization->isAllowed('MSS_SecurityApiFirewall::manage');
    }

    public function firewallEnabled(): bool
    {
        return $this->settings->isEnabled();
    }

    public function guestDenied(): bool
    {
        return $this->settings->isGuestDenied();
    }

    public function formKey(): string
    {
        return $this->formKey->getFormKey();
    }

}
