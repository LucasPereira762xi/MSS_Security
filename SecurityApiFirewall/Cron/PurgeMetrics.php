<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Cron;

use MSS\SecurityApiFirewall\Model\Metrics\Recorder;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use Psr\Log\LoggerInterface;

class PurgeMetrics
{
    public function __construct(private Recorder $recorder, private Settings $settings,
        private Clock $clock, private LoggerInterface $logger)
    {
    }

    public function execute(): void
    {
        try {
            $before = intdiv($this->clock->now() - $this->settings->retentionDays() * 86400, 3600) * 3600;
            for ($batch = 0; $batch < 10; $batch++) {
                $removed = $this->recorder->purge($before);
                if ($removed < 1000) {
                    break;
                }
            }
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall metric cleanup failed',
                ['exception_class' => get_class($exception)]);
        }
    }
}
