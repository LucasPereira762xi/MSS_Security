<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\Options;

use Magento\Framework\Data\OptionSourceInterface;
use MSS\SecurityApiFirewall\Model\Integration\Directory;

class Integrations implements OptionSourceInterface
{
    public function __construct(private Directory $directory)
    {
    }

    public function toOptionArray(): array
    {
        return $this->directory->activeOptions();
    }
}
