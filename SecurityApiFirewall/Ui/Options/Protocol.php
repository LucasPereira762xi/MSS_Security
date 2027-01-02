<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Options;

use Magento\Framework\Data\OptionSourceInterface;

class Protocol implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [['value' => 'rest', 'label' => __('REST')],
            ['value' => 'graphql', 'label' => __('GraphQL')]];
    }
}
