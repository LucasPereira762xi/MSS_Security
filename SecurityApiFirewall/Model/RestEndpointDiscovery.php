<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

use Magento\Webapi\Model\Config\Converter;
use Magento\Webapi\Model\ConfigInterface;

class RestEndpointDiscovery
{
    private ConfigInterface $config;

    public function __construct(ConfigInterface $config)
    {
        $this->config = $config;
    }

    /** @return array<string, array<string, mixed>> */
    public function discover(): array
    {
        $result = [];
        $services = $this->config->getServices();
        if (!isset($services[Converter::KEY_ROUTES]) || !is_array($services[Converter::KEY_ROUTES])) {
            throw new \RuntimeException('Merged Webapi routes are unavailable');
        }
        foreach ($services[Converter::KEY_ROUTES] as $template => $methods) {
            foreach ($methods as $method => $data) {
                $method = strtoupper($method);
                $resources = array_keys($data[Converter::KEY_ACL_RESOURCES]);
                sort($resources, SORT_STRING);
                $key = $template . '|' . $method;
                $result[$key] = [
                    'route_key' => hash('sha256', $key),
                    'route_template' => $template,
                    'http_method' => $method,
                    'service_class' => $data[Converter::KEY_SERVICE][Converter::KEY_SERVICE_CLASS],
                    'service_method' => $data[Converter::KEY_SERVICE][Converter::KEY_SERVICE_METHOD],
                    'acl_resources' => json_encode($resources, JSON_THROW_ON_ERROR),
                    'access_type' => in_array('anonymous', $resources, true) ? 'anonymous'
                        : (in_array('self', $resources, true) ? 'self' : 'restricted'),
                    'is_secure' => !empty($data[Converter::KEY_SECURE]) ? 1 : 0,
                ];
            }
        }
        ksort($result, SORT_STRING);
        return $result;
    }
}
