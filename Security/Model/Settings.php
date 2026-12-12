<?php

declare(strict_types=1);

namespace MSS\Security\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;

class Settings
{
    private const OVERVIEW_PATH = 'mss_security/general/overview_enabled';
    private const SCORE_PATH = 'mss_security/general/score_enabled';

    private ScopeConfigInterface $scopeConfig;

    public function __construct(ScopeConfigInterface $scopeConfig)
    {
        $this->scopeConfig = $scopeConfig;
    }

    public function isOverviewEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::OVERVIEW_PATH, ScopeConfigInterface::SCOPE_TYPE_DEFAULT);
    }

    public function isScoreEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::SCORE_PATH, ScopeConfigInterface::SCOPE_TYPE_DEFAULT);
    }
}
