<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Options;

use Magento\Framework\Data\OptionSourceInterface;

class Access implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => 'anonymous', 'label' => __('Anonymous')],
            ['value' => 'self', 'label' => __('Self')],
            ['value' => 'restricted', 'label' => __('Restricted')],
        ];
    }
}
