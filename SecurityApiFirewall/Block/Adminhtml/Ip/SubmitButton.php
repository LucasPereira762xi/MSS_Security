<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Block\Adminhtml\Ip;

use Magento\Framework\App\RequestInterface;
use Magento\Framework\View\Element\UiComponent\Control\ButtonProviderInterface;

class SubmitButton implements ButtonProviderInterface
{
    public function __construct(private RequestInterface $request)
    {
    }

    public function getButtonData(): array
    {
        $type = $this->request->getParam('type', 'policy');
        $label = $type === 'test' ? __('Test IP')
            : ($type === 'proxy' ? __('Save trusted proxies') : __('Save IP allowlist'));
        return [
            'label' => $label,
            'class' => 'save primary',
            'sort_order' => 90,
            'data_attribute' => ['mage-init' => ['buttonAdapter' => ['actions' => [[
                'targetName' => 'mss_api_firewall_ip_form.mss_api_firewall_ip_form',
                'actionName' => 'save',
                'params' => [false],
            ]]]]],
        ];
    }
}
