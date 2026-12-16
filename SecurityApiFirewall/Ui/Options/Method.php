<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Options;

use Magento\Framework\Data\OptionSourceInterface;

class Method implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return array_map(static fn (string $method): array => ['value' => $method, 'label' => $method],
            ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
    }
}
