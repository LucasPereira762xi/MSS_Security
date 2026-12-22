<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\DataProvider;

use Magento\Framework\App\RequestInterface;
use Magento\Ui\DataProvider\AbstractDataProvider;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Settings;

class IpForm extends AbstractDataProvider
{
    public function __construct($name, $primaryFieldName, $requestFieldName,
        private RequestInterface $request, private Repository $repository, private Settings $settings,
        array $meta = [], array $data = [])
    {
        parent::__construct($name, $primaryFieldName, $requestFieldName, $meta, $data);
    }

    public function getData(): array
    {
        $type = $this->type();
        $scope = $this->request->getParam('ip_scope', 'global');
        $scope = in_array($scope, ['global', 'endpoint', 'method'], true) ? $scope : 'global';
        $template = $scope === 'global' ? '' : (string) $this->request->getParam('template', '');
        $method = $scope === 'method' ? (string) $this->request->getParam('method', '') : '';
        $networks = [];
        if ($type === 'policy') {
            $key = $scope === 'global' ? 'global' : $template . '|' . ($scope === 'method' ? $method : '*');
            $networks = $this->repository->ipSnapshot()[$key] ?? [];
        }
        return [1 => [
            'scope' => ['policy' => 'ip_policy', 'proxy' => 'ip_proxy', 'test' => 'ip_test'][$type],
            'ip_scope' => $scope,
            'template' => $template,
            'method' => $method,
            'mode' => $networks ? 'allowlist' : 'any',
            'networks' => $type === 'proxy' ? $this->settings->trustedProxyNetworks() : implode("\n", $networks),
            'ip_address' => '',
        ]];
    }

    public function getMeta(): array
    {
        $meta = parent::getMeta();
        $type = $this->type();
        foreach (['mode' => $type === 'policy', 'networks' => $type !== 'test',
            'ip_address' => $type === 'test'] as $field => $visible) {
            $meta['ip_settings']['children'][$field]['arguments']['data']['config']['visible'] = $visible;
        }
        if ($type === 'proxy') {
            $meta['ip_settings']['children']['networks']['arguments']['data']['config']['notice'] =
                (string) __('One trusted proxy network per line.');
        }
        if ($type === 'test') {
            $meta['ip_settings']['children']['ip_address']['arguments']['data']['config']['validation'] =
                ['required-entry' => true];
        }
        return $meta;
    }

    public function addFilter(\Magento\Framework\Api\Filter $filter)
    {
        // The editor has one synthetic record; there is no collection to filter.
        return $this;
    }

    private function type(): string
    {
        $type = $this->request->getParam('type', 'policy');
        return in_array($type, ['policy', 'proxy', 'test'], true) ? $type : 'policy';
    }
}
