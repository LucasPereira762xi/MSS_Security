<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Column;

use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use Magento\Ui\Component\Listing\Columns\Column;
use MSS\SecurityApiFirewall\Model\Policy\Repository;

class PolicyState extends Column
{
    public function __construct(ContextInterface $context, UiComponentFactory $uiComponentFactory,
        private Repository $policies, array $components = [], array $data = [])
    {
        parent::__construct($context, $uiComponentFactory, $components, $data);
    }

    public function prepareDataSource(array $dataSource): array
    {
        if (!isset($dataSource['data']['items'])) {
            return $dataSource;
        }
        $endpointPolicies = $this->policies->snapshot();
        $methodPolicies = $this->policies->methodSnapshot();
        $guestExceptions = $this->policies->guestExceptionSnapshot();
        $ipPolicies = $this->getData('name') === 'ip_policy' ? $this->policies->ipSnapshot() : [];
        $integrationPolicies = $this->getData('name') === 'integration_policy'
            ? $this->policies->integrationSnapshot() : [];
        foreach ($dataSource['data']['items'] as &$item) {
            $template = $item['route_template'];
            $method = $item['http_method'];
            switch ($this->getData('name')) {
                case 'endpoint_policy':
                    $value = ($endpointPolicies[$template] ?? true) ? __('Enabled') : __('Disabled');
                    break;
                case 'method_policy':
                    $value = ucfirst($methodPolicies[$template . '|' . $method] ?? 'inherit');
                    break;
                case 'guest_policy':
                    $value = $item['access_type'] !== 'anonymous' ? __('Not applicable') :
                        (($guestExceptions[$template . '|*'] ?? false) ? __('Endpoint exception') :
                            (($guestExceptions[$template . '|' . $method] ?? false) ? __('Method exception') : __('None')));
                    break;
                case 'ip_policy':
                    $parts = [];
                    if (isset($ipPolicies['global'])) {
                        $parts[] = (string) __('Global');
                    }
                    if (isset($ipPolicies[$template . '|*'])) {
                        $parts[] = (string) __('Endpoint');
                    }
                    if (isset($ipPolicies[$template . '|' . $method])) {
                        $parts[] = (string) __('Method');
                    }
                    $value = $parts ? implode(' + ', $parts) : __('Any IP');
                    break;
                case 'integration_policy':
                    $parts = [];
                    foreach (['Endpoint' => $template . '|*', 'Method' => $template . '|' . $method] as $label => $key) {
                        if (!isset($integrationPolicies[$key])) {
                            continue;
                        }
                        $rule = $integrationPolicies[$key];
                        $parts[] = (string) __($label) . ': '
                            . ($rule['mode'] === 'allowlist' ? count($rule['ids']) . ' allowed' : 'any')
                            . ($rule['integration_only'] ? ', integration only' : '');
                    }
                    $value = $parts ? implode(' + ', $parts) : __('Any integration');
                    break;
                default:
                    $value = '';
            }
            $item[$this->getData('name')] = (string) $value;
        }
        unset($item);
        return $dataSource;
    }
}
