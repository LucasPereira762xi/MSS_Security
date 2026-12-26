<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\DataProvider;

use Magento\Framework\App\RequestInterface;
use Magento\Ui\DataProvider\AbstractDataProvider;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;

class RateForm extends AbstractDataProvider
{
    public function __construct($name, $primaryFieldName, $requestFieldName,
        private RequestInterface $request, private RuleRepository $rules,
        array $meta = [], array $data = [])
    {
        parent::__construct($name, $primaryFieldName, $requestFieldName, $meta, $data);
    }

    public function getData(): array
    {
        $scope = $this->request->getParam('rate_scope', 'global');
        $scope = in_array($scope, ['global', 'endpoint', 'method'], true) ? $scope : 'global';
        $template = $scope === 'global' ? '' : (string) $this->request->getParam('template', '');
        $method = $scope === 'method' ? (string) $this->request->getParam('method', '') : '';
        $key = $scope === 'global' ? 'global' : $template . '|' . ($scope === 'method' ? $method : '*');
        $rule = $this->rules->snapshot()[$key] ?? null;
        return [1 => ['scope' => 'rate_policy', 'rate_scope' => $scope,
            'template' => $template, 'method' => $method, 'enabled' => $rule === null ? '0' : '1',
            'max_requests' => $rule['max_requests'] ?? '', 'window_seconds' => $rule['window_seconds'] ?? '']];
    }

    public function addFilter(\Magento\Framework\Api\Filter $filter)
    {
        return $this;
    }
}
