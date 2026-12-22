<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Options;

use Magento\Framework\Data\OptionSourceInterface;

class IntegrationMode implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => 'any', 'label' => __('Any integration')],
            ['value' => 'allowlist', 'label' => __('Allowlist')],
        ];
    }
}
