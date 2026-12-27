<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Cron;

use MSS\SecurityApiFirewall\Model\History\Recorder;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;
use Psr\Log\LoggerInterface;

class PurgeBlockedHistory
{
    public function __construct(private Recorder $recorder, private Settings $settings,
        private Clock $clock, private LoggerInterface $logger)
    {
    }

    public function execute(): void
    {
        try {
            $before = gmdate('Y-m-d H:i:s', $this->clock->now() - $this->settings->historyRetentionDays() * 86400);
            for ($batch = 0; $batch < 10; $batch++) {
                if ($this->recorder->purge($before) < 1000) {
                    break;
                }
            }
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall blocked-history cleanup failed',
                ['exception_class' => get_class($exception)]);
        }
    }
}
