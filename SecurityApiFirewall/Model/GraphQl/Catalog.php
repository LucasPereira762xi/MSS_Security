<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\GraphQl;

use Magento\Framework\GraphQl\ConfigInterface;

class Catalog
{
    public function __construct(private ConfigInterface $config)
    {
    }

    public function fields(): array
    {
        $result = [];
        foreach (['Query', 'Mutation'] as $type) {
            foreach (array_keys($this->config->getConfigElement($type)->getFields()) as $name) {
                $field = $type . '.' . $name;
                if (PolicyRepository::validField($field)) {
                    $result[] = $field;
                }
            }
        }
        sort($result, SORT_STRING);
        return $result;
    }

    public function contains(string $field): bool
    {
        return in_array($field, $this->fields(), true);
    }
}
