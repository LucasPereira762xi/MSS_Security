<?php
declare(strict_types=1);

namespace MSS\Security\Model;

use MSS\Security\Api\IndicatorProviderInterface;

class OverviewData
{
    private array $providers;

    public function __construct(array $providers = [])
    {
        $this->providers = $providers;
    }

    public function indicators(): array
    {
        $result = [];
        foreach ($this->providers as $source => $provider) {
            if (!is_string($source) || !$provider instanceof IndicatorProviderInterface) {
                continue;
            }
            foreach ($provider->indicators() as $indicator) {
                if (!is_array($indicator) || !is_string($indicator['label'] ?? null)
                    || !is_scalar($indicator['value'] ?? null)) {
                    continue;
                }
                $result[] = ['source' => $source, 'label' => $indicator['label'], 'value' => (string) $indicator['value']];
            }
        }
        return $result;
    }
}
