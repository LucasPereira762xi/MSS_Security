<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use MSS\Security\Model\License\MagentoStore;
use PHPUnit\Framework\TestCase;

class LicenseStoreTest extends TestCase
{
    public function testGeneratedInstallationIdRemainsStableWithinRequest(): void
    {
        $config = $this->createMock(ScopeConfigInterface::class);
        $config->method('getValue')->willReturn('');
        $writer = $this->createMock(WriterInterface::class);
        $writer->expects(self::once())->method('save');
        $store = new MagentoStore($config, $writer, $this->createMock(EncryptorInterface::class), $this->createMock(TypeListInterface::class));
        $first = $store->installationId();
        self::assertSame($first, $store->installationId());
        self::assertMatchesRegularExpression('/^[a-f0-9]{32}$/', $first);
    }

    public function testReadsDecryptedMagentoKeyAndEncryptsPrivateState(): void
    {
        $config = $this->createMock(ScopeConfigInterface::class);
        $config->method('getValue')->willReturnCallback(static function (string $path): string {
            return match ($path) {
                'mss_general/license/key' => 'private-key-from-config-processor',
                'mss_security/license/state' => 'encrypted-state',
                default => '',
            };
        });
        $writes = [];
        $writer = $this->createMock(WriterInterface::class);
        $writer->method('save')->willReturnCallback(static function (...$args) use (&$writes): void { $writes[] = $args; });
        $encryptor = $this->createMock(EncryptorInterface::class);
        $encryptor->method('decrypt')->with('encrypted-state')->willReturn('{"confirmed":"valid"}');
        $encryptor->method('encrypt')->willReturnCallback(static fn (string $value): string => 'encrypted:' . $value);
        $cache = $this->createMock(TypeListInterface::class);
        $store = new MagentoStore($config, $writer, $encryptor, $cache);

        self::assertSame('private-key-from-config-processor', $store->key());
        self::assertSame(['confirmed' => 'valid'], $store->load());
        $store->save(['proof' => 'private-proof']);
        self::assertSame('mss_security/license/state', $writes[0][0]);
        self::assertStringStartsWith('encrypted:', $writes[0][1]);
        self::assertStringNotContainsString('private-proof', $writes[0][0]);
    }
}
