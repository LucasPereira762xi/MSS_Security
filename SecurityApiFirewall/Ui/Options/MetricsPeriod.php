<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Options;

use Magento\Framework\Data\OptionSourceInterface;

class MetricsPeriod implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => 24, 'label' => __('Last 24 hours')],
            ['value' => 168, 'label' => __('Last 7 days')],
            ['value' => 720, 'label' => __('Last 30 days')],
        ];
    }
}
