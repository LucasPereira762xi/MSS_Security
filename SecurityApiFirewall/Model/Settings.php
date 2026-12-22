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

    public function __construct(private ScopeConfigInterface $config, private WriterInterface $writer,
        private TypeListInterface $cacheTypes)
    {
    }

    public function isEnabled(): bool
    {
        return $this->config->isSetFlag(self::ENABLED_PATH);
    }

    public function setEnabled(bool $enabled): void
    {
        $this->writer->save(self::ENABLED_PATH, $enabled ? '1' : '0');
        $this->cacheTypes->cleanType('config');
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
