<?php

declare(strict_types=1);

namespace MSS\Security\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Psr\Log\LoggerInterface;

class Settings
{
    private const OVERVIEW_PATH = 'mss_security/general/overview_enabled';
    private const SCORE_PATH = 'mss_security/general/score_enabled';

    private ScopeConfigInterface $scopeConfig;
    private LoggerInterface $logger;

    public function __construct(ScopeConfigInterface $scopeConfig, LoggerInterface $logger)
    {
        $this->scopeConfig = $scopeConfig;
        $this->logger = $logger;
    }

    public function isOverviewEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::OVERVIEW_PATH, ScopeConfigInterface::SCOPE_TYPE_DEFAULT);
    }

    public function isScoreEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::SCORE_PATH, ScopeConfigInterface::SCOPE_TYPE_DEFAULT);
    }
    public function eventRetentionDays(): int
    {
        $value = $this->scopeConfig->getValue('mss_security/general/event_retention_days', ScopeConfigInterface::SCOPE_TYPE_DEFAULT);
        $days = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 3650]]);
        if ($days === false) {
            $this->logger->warning('Invalid MSS event retention configuration; using 90 days');
            return 90;
        }
        return $days;
    }
}
