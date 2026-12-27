<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

use Magento\Framework\App\CacheInterface;
use MSS\Security\Api\RecordPublisherInterface;
use Psr\Log\LoggerInterface;

class RefreshFailureReporter
{
    private const CACHE_KEY = 'mss_api_firewall_catalog_failure_reported';
    private CacheInterface $cache;
    private RecordPublisherInterface $publisher;
    private LoggerInterface $logger;

    public function __construct(CacheInterface $cache, RecordPublisherInterface $publisher, LoggerInterface $logger)
    {
        $this->cache = $cache;
        $this->publisher = $publisher;
        $this->logger = $logger;
    }

    public function report(\Throwable $exception): void
    {
        $this->logger->error('API endpoint catalog refresh failed', ['exception_class' => get_class($exception)]);
        try {
            if ($this->cache->load(self::CACHE_KEY)) {
                return;
            }
            $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.catalog.refresh_failed',
                'REST endpoint catalog refresh failed', 'warning', ['actor_type' => 'system']);
            $this->cache->save('1', self::CACHE_KEY, [], 3600);
        } catch (\Throwable $ignored) {
            $this->logger->warning('API catalog failure event publication failed', ['exception_class' => get_class($ignored)]);
        }
    }
}
