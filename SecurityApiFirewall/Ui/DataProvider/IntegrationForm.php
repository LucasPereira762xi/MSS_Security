<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\DataProvider;

use Magento\Framework\App\RequestInterface;
use Magento\Ui\DataProvider\AbstractDataProvider;
use MSS\SecurityApiFirewall\Model\Policy\Repository;

class IntegrationForm extends AbstractDataProvider
{
    public function __construct($name, $primaryFieldName, $requestFieldName,
        private RequestInterface $request, private Repository $repository,
        array $meta = [], array $data = [])
    {
        parent::__construct($name, $primaryFieldName, $requestFieldName, $meta, $data);
    }

    public function getData(): array
    {
        $scope = $this->request->getParam('integration_scope', 'endpoint');
        $scope = in_array($scope, ['endpoint', 'method'], true) ? $scope : 'endpoint';
        $template = (string) $this->request->getParam('template', '');
        $method = $scope === 'method' ? (string) $this->request->getParam('method', '') : '';
        $key = $template . '|' . ($scope === 'method' ? $method : '*');
        $rule = $this->repository->integrationSnapshot()[$key] ??
            ['mode' => 'any', 'ids' => [], 'integration_only' => false];
        return [1 => [
            'scope' => 'integration_policy', 'integration_scope' => $scope,
            'template' => $template, 'method' => $method,
            'mode' => $rule['mode'], 'integration_ids' => $rule['ids'],
            'integration_only' => $rule['integration_only'] ? '1' : '0',
        ]];
    }

    public function addFilter(\Magento\Framework\Api\Filter $filter)
    {
        return $this;
    }
}
