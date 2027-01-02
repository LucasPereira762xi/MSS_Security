<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

use Magento\Framework\App\CacheInterface;
use MSS\Security\Api\RecordPublisherInterface;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use Psr\Log\LoggerInterface;

class BlockEventPublisher
{
    public function __construct(private CacheInterface $cache, private RecordPublisherInterface $publisher,
        private LoggerInterface $logger)
    {
    }

    public function publish(RequestContext $context, string $reason): ?int
    {
        $key = 'mss_api_block_' . hash('sha256', $context->template() . '|' . $context->method());
        try {
            if ($this->cache->load($key)) {
                return null;
            }
            $this->cache->save('1', $key, [], 60);
            return $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.request.blocked',
                ($context->protocol() === 'graphql' ? 'GraphQL' : 'REST') . ' request blocked by API firewall', 'warning',
                ['request_path' => $context->template(), 'request_method' => $context->method(),
                    'metadata' => ['reason' => $reason]]);
        } catch (\Throwable $exception) {
            $this->logger->warning('API firewall blocked-event publication failed',
                ['exception_class' => get_class($exception)]);
            return null;
        }
    }
}
