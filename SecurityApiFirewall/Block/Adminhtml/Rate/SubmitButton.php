<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Block\Adminhtml\Rate;

use Magento\Framework\View\Element\UiComponent\Control\ButtonProviderInterface;

class SubmitButton implements ButtonProviderInterface
{
    public function getButtonData(): array
    {
        return [
            'label' => __('Save rate limit'), 'class' => 'save primary', 'sort_order' => 90,
            'data_attribute' => ['mage-init' => [
                'MSS_SecurityApiFirewall/js/confirm-integration' => [
                    'targetName' => 'mss_api_firewall_rate_form.mss_api_firewall_rate_form',
                    'message' => (string) __('Apply this rate limit change?'),
                ],
            ]],
        ];
    }
}
