<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use Magento\Framework\App\Cache\TypeListInterface;

class Settings
{
    public const ENABLED_PATH = 'mss_api_firewall/general/enabled';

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
}
