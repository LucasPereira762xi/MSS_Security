<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Block\Adminhtml\Integration;

use Magento\Framework\View\Element\UiComponent\Control\ButtonProviderInterface;

class SubmitButton implements ButtonProviderInterface
{
    public function getButtonData(): array
    {
        return [
            'label' => __('Save integration policy'),
            'class' => 'save primary',
            'sort_order' => 90,
            'data_attribute' => ['mage-init' => [
                'MSS_SecurityApiFirewall/js/confirm-integration' => [
                    'targetName' => 'mss_api_firewall_integration_form.mss_api_firewall_integration_form',
                    'message' => (string) __('Apply this integration policy change?'),
                ],
            ]],
        ];
    }
}
