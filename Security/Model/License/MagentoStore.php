<?php
declare(strict_types=1);

namespace MSS\Security\Model\License;

use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use Magento\Framework\Encryption\EncryptorInterface;

final class MagentoStore implements StoreInterface
{
    private const KEY_PATH = 'mss_general/license/key';
    private const ID_PATH = 'mss_security/license/installation_id';
    private const STATE_PATH = 'mss_security/license/state';

    private ScopeConfigInterface $config;
    private WriterInterface $writer;
    private EncryptorInterface $encryptor;
    private TypeListInterface $cacheTypes;
    private ?string $installationId = null;

    public function __construct(
        ScopeConfigInterface $config,
        WriterInterface $writer,
        EncryptorInterface $encryptor,
        TypeListInterface $cacheTypes
    ) {
        $this->config = $config;
        $this->writer = $writer;
        $this->encryptor = $encryptor;
        $this->cacheTypes = $cacheTypes;
    }

    public function key(): string
    {
        // Magento's encrypted config metadata decrypts this field when read through ScopeConfig.
        return trim((string) $this->config->getValue(self::KEY_PATH));
    }

    public function installationId(): string
    {
        if ($this->installationId !== null) {
            return $this->installationId;
        }
        $id = (string) $this->config->getValue(self::ID_PATH);
        if ($id !== '') {
            return $this->installationId = $id;
        }
        $id = bin2hex(random_bytes(16));
        $this->writer->save(self::ID_PATH, $id);
        $this->cacheTypes->cleanType('config');
        return $this->installationId = $id;
    }

    public function load(): array
    {
        $stored = (string) $this->config->getValue(self::STATE_PATH);
        if ($stored === '') {
            return [];
        }
        try {
            $state = json_decode($this->encryptor->decrypt($stored), true, 16, JSON_THROW_ON_ERROR);
            return is_array($state) ? $state : [];
        } catch (\Throwable $error) {
            return [];
        }
    }

    public function save(array $state): void
    {
        $encoded = json_encode($state, JSON_THROW_ON_ERROR);
        $this->writer->save(self::STATE_PATH, $this->encryptor->encrypt($encoded));
        $this->cacheTypes->cleanType('config');
    }
}
