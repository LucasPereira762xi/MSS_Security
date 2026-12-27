<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Metrics;

use MSS\Security\Api\IndicatorProviderInterface;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;

class IndicatorProvider implements IndicatorProviderInterface
{
    public function __construct(private Report $report, private Clock $clock)
    {
    }

    public function indicators(): array
    {
        try {
            $summary = $this->report->summary(24, $this->clock->now());
        } catch (\Throwable $ignored) {
            return [];
        }
        return [
            ['label' => 'REST requests observed (last 24h)', 'value' => (string) $summary['total']],
            ['label' => 'MSS blocks (last 24h)', 'value' => (string) $summary['mss_blocked']],
            ['label' => 'Would block (last 24h)', 'value' => (string) $summary['would_block']],
        ];
    }
}
