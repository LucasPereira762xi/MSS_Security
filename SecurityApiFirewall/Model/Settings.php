<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use Magento\Framework\App\Cache\TypeListInterface;
use MSS\SecurityApiFirewall\Model\Ip\Networks;

class Settings
{
    public const ENABLED_PATH = 'mss_api_firewall/general/enabled';
    public const DENY_GUEST_PATH = 'mss_api_firewall/guest/deny_guest';
    public const TRUSTED_PROXIES_PATH = 'mss_api_firewall/ip/trusted_proxies';
    public const MONITORING_ENABLED_PATH = 'mss_api_firewall/monitoring/enabled';
    public const OBSERVE_PATH = 'mss_api_firewall/monitoring/observe';
    public const RETENTION_DAYS_PATH = 'mss_api_firewall/monitoring/retention_days';
    public const HISTORY_RETENTION_DAYS_PATH = 'mss_api_firewall/history/retention_days';
    public const HISTORY_LIMIT_PATH = 'mss_api_firewall/history/detail_limit_per_hour';
    public const GRAPHQL_PATH = 'mss_api_firewall/graphql/';
    public const LEARNING_ENABLED_PATH = 'mss_api_firewall/learning/enabled';

    public function __construct(private ScopeConfigInterface $config, private WriterInterface $writer,
        private TypeListInterface $cacheTypes)
    {
    }

    public function isEnabled(): bool
    {
        return $this->config->isSetFlag(self::ENABLED_PATH);
    }

    public function isGraphQlEnabled(): bool { return $this->config->isSetFlag(self::GRAPHQL_PATH . 'enabled'); }
    public function isGraphQlTransportDenied(): bool { return $this->config->isSetFlag(self::GRAPHQL_PATH . 'deny_transport'); }
    public function isGraphQlGuestDenied(): bool { return $this->config->isSetFlag(self::GRAPHQL_PATH . 'deny_guest'); }
    public function isGraphQlIntrospectionDenied(): bool { return $this->config->isSetFlag(self::GRAPHQL_PATH . 'deny_introspection'); }
    public function graphQlMaxBytes(): int { return $this->graphQlLimit('max_bytes', 1048576); }
    public function graphQlMaxDepth(): int { return $this->graphQlLimit('max_depth', 1000); }
    public function graphQlMaxNodes(): int { return $this->graphQlLimit('max_nodes', 10000); }
    public function graphQlGlobalRate(): array
    {
        $max = $this->graphQlLimit('max_requests', 100000);
        $window = $this->graphQlLimit('window_seconds', 86400);
        return $max > 0 && $window > 0 ? ['max_requests' => $max, 'window_seconds' => $window] : [];
    }

    private function graphQlLimit(string $name, int $ceiling): int
    {
        $value = filter_var($this->config->getValue(self::GRAPHQL_PATH . $name), FILTER_VALIDATE_INT);
        return $value !== false && $value >= 1 && $value <= $ceiling ? $value : 0;
    }

    public function setEnabled(bool $enabled): void
    {
        $this->writer->save(self::ENABLED_PATH, $enabled ? '1' : '0');
        $this->cacheTypes->cleanType('config');
    }

    public function isObserve(): bool
    {
        return $this->config->isSetFlag(self::OBSERVE_PATH) || $this->isLearningEnabled();
    }

    public function isLearningEnabled(): bool
    {
        return $this->config->isSetFlag(self::LEARNING_ENABLED_PATH);
    }

    public function setLearningEnabled(bool $enabled): void
    {
        $this->writer->save(self::LEARNING_ENABLED_PATH, $enabled ? '1' : '0');
        $this->cacheTypes->cleanType('config');
    }

    public function setObserve(bool $enabled): void
    {
        $this->writer->save(self::OBSERVE_PATH, $enabled ? '1' : '0');
        $this->cacheTypes->cleanType('config');
    }

    public function isMonitoringEnabled(): bool
    {
        return $this->isObserve() || $this->config->isSetFlag(self::MONITORING_ENABLED_PATH);
    }

    public function retentionDays(): int
    {
        $value = filter_var($this->config->getValue(self::RETENTION_DAYS_PATH), FILTER_VALIDATE_INT);
        return $value !== false && $value >= 1 && $value <= 365 ? $value : 30;
    }

    public function historyRetentionDays(): int
    {
        $value = filter_var($this->config->getValue(self::HISTORY_RETENTION_DAYS_PATH), FILTER_VALIDATE_INT);
        return $value !== false && $value >= 1 && $value <= 365 ? $value : 30;
    }

    public function historyLimitPerHour(): int
    {
        $value = filter_var($this->config->getValue(self::HISTORY_LIMIT_PATH), FILTER_VALIDATE_INT);
        return $value !== false && $value >= 1 && $value <= 100000 ? $value : 1000;
    }

    public function isGuestDenied(): bool
    {
        return $this->config->isSetFlag(self::DENY_GUEST_PATH);
    }

    public function setGuestDenied(bool $denied): void
    {
        $this->writer->save(self::DENY_GUEST_PATH, $denied ? '1' : '0');
        $this->cacheTypes->cleanType('config');
    }

    public function trustedProxyNetworks(): string
    {
        return (string) $this->config->getValue(self::TRUSTED_PROXIES_PATH);
    }

    public function setTrustedProxyNetworks(string $input): void
    {
        $networks = trim($input) === '' ? [] : Networks::parse($input);
        $this->writer->save(self::TRUSTED_PROXIES_PATH, implode("\n", $networks));
        $this->cacheTypes->cleanType('config');
    }
}
