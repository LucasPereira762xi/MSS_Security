<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Options;

use Magento\Framework\Data\OptionSourceInterface;

class Status implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => 'present', 'label' => __('Present')],
            ['value' => 'stale', 'label' => __('Stale')],
        ];
    }
}
