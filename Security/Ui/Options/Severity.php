<?php
declare(strict_types=1);

namespace MSS\Security\Ui\Options;

use Magento\Framework\Data\OptionSourceInterface;

class Severity implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => 'info', 'label' => __('Info')],
            ['value' => 'warning', 'label' => __('Warning')],
            ['value' => 'critical', 'label' => __('Critical')],
        ];
    }
}
