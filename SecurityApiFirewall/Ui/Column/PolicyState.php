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
                default:
                    $value = '';
            }
            $item[$this->getData('name')] = (string) $value;
        }
        unset($item);
        return $dataSource;
    }
}
