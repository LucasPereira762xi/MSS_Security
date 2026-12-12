<?php
declare(strict_types=1);

namespace MSS\Security\Cron;

use MSS\Security\Model\RecordRepository;
use MSS\Security\Model\Settings;
use Psr\Log\LoggerInterface;

class PurgeEvents
{
    private RecordRepository $records;
    private Settings $settings;
    private LoggerInterface $logger;

    public function __construct(RecordRepository $records, Settings $settings, LoggerInterface $logger)
    {
        $this->records = $records;
        $this->settings = $settings;
        $this->logger = $logger;
    }

    public function execute(): void
    {
        $cutoff = gmdate('Y-m-d H:i:s', time() - $this->settings->eventRetentionDays() * 86400);
        try {
            $this->records->purgeEvents($cutoff);
        } catch (\PDOException | \Zend_Db_Exception $exception) {
            $this->logger->error('MSS event retention failed', ['category' => get_class($exception)]);
        }
    }
}
