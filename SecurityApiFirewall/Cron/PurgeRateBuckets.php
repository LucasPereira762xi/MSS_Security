<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Cron;

use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\RateLimit\Counter;
use Psr\Log\LoggerInterface;

class PurgeRateBuckets
{
    public function __construct(private Counter $counter, private Clock $clock, private LoggerInterface $logger)
    {
    }

    public function execute(): void
    {
        try {
            // Keep completed windows for one hour to allow operational inspection.
            $before = $this->clock->now() - 3600;
            do {
                $removed = $this->counter->purgeExpired($before);
            } while ($removed === 1000);
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall expired rate bucket cleanup failed',
                ['exception_class' => get_class($exception)]);
        }
    }
}
