<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Column;

use Magento\Framework\AuthorizationInterface;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use Magento\Ui\Component\Listing\Columns\Column;
use MSS\SecurityApiFirewall\Model\Policy\Repository;

class EndpointActions extends Column
{
    public function __construct(ContextInterface $context, UiComponentFactory $uiComponentFactory,
        private Repository $policies, private AuthorizationInterface $authorization,
        private UrlInterface $urlBuilder, array $components = [], array $data = [])
    {
        parent::__construct($context, $uiComponentFactory, $components, $data);
    }

    public function prepareDataSource(array $dataSource): array
    {
        if (!isset($dataSource['data']['items'])
            || !$this->authorization->isAllowed('MSS_SecurityApiFirewall::manage')) {
            return $dataSource;
        }
        $endpoints = $this->policies->snapshot();
        $methods = $this->policies->methodSnapshot();
        $exceptions = $this->policies->guestExceptionSnapshot();
        foreach ($dataSource['data']['items'] as &$item) {
            $actions = [];
            if ($item['status'] === 'present') {
                $template = $item['route_template'];
                $method = $item['http_method'];
                $enabled = $endpoints[$template] ?? true;
                $actions['endpoint'] = $this->action(
                    $enabled ? __('Disable endpoint') : __('Enable endpoint'),
                    ['scope' => 'endpoint', 'template' => $template, 'enabled' => $enabled ? '0' : '1']);
                $methodState = $methods[$template . '|' . $method] ?? 'inherit';
                foreach (['inherit' => __('Inherit method'), 'allow' => __('Allow method'),
                    'deny' => __('Deny method')] as $state => $label) {
                    if ($state !== $methodState) {
                        $actions['method_' . $state] = $this->action($label,
                            ['scope' => 'method', 'template' => $template, 'method' => $method, 'state' => $state]);
                    }
                }
                if ($item['access_type'] === 'anonymous') {
                    foreach ([$method => 'method', '*' => 'endpoint'] as $exceptionMethod => $scope) {
                        $excepted = $exceptions[$template . '|' . $exceptionMethod] ?? false;
                        $actions['guest_' . $scope] = $this->action(
                            $excepted ? __('Remove guest %1 exception', $scope) : __('Add guest %1 exception', $scope),
                            ['scope' => 'guest_exception', 'template' => $template,
                                'method' => $exceptionMethod, 'enabled' => $excepted ? '0' : '1']);
                    }
                }
                $actions['ip_endpoint'] = [
                    'href' => $this->urlBuilder->getUrl('mss_api_firewall/ip/edit',
                        ['ip_scope' => 'endpoint', 'template' => $template]),
                    'label' => (string) __('Edit endpoint IP allowlist'),
                ];
                $actions['ip_method'] = [
                    'href' => $this->urlBuilder->getUrl('mss_api_firewall/ip/edit',
                        ['ip_scope' => 'method', 'template' => $template, 'method' => $method]),
                    'label' => (string) __('Edit method IP allowlist'),
                ];
                $actions['integration_endpoint'] = [
                    'href' => $this->urlBuilder->getUrl('mss_api_firewall/integration/edit',
                        ['integration_scope' => 'endpoint', 'template' => $template]),
                    'label' => (string) __('Edit endpoint integrations'),
                ];
                $actions['integration_method'] = [
                    'href' => $this->urlBuilder->getUrl('mss_api_firewall/integration/edit',
                        ['integration_scope' => 'method', 'template' => $template, 'method' => $method]),
                    'label' => (string) __('Edit method integrations'),
                ];
                $actions['rate_endpoint'] = [
                    'href' => $this->urlBuilder->getUrl('mss_api_firewall/rate/edit',
                        ['rate_scope' => 'endpoint', 'template' => $template]),
                    'label' => (string) __('Edit endpoint rate limit'),
                ];
                $actions['rate_method'] = [
                    'href' => $this->urlBuilder->getUrl('mss_api_firewall/rate/edit',
                        ['rate_scope' => 'method', 'template' => $template, 'method' => $method]),
                    'label' => (string) __('Edit method rate limit'),
                ];
            }
            $item[$this->getData('name')] = $actions;
        }
        unset($item);
        return $dataSource;
    }

    private function action($label, array $params): array
    {
        return [
            'href' => $this->urlBuilder->getUrl('mss_api_firewall/policy/save', $params),
            'label' => (string) $label,
            'post' => true,
            'confirm' => ['title' => (string) __('Confirm policy change'),
                'message' => (string) __('Apply this API firewall change?')],
        ];
    }
}
