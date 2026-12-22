<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class IpSettingsTest extends TestCase
{
    public function testTrustedProxyConfigurationIsCanonicalAndSeparate(): void
    {
        $config = $this->createMock(ScopeConfigInterface::class);
        $config->method('getValue')->with(Settings::TRUSTED_PROXIES_PATH)->willReturn('10.0.0.0/8');
        $writer = $this->createMock(WriterInterface::class);
        $writer->expects(self::once())->method('save')->with(Settings::TRUSTED_PROXIES_PATH,
            "192.0.2.0/24\n2001:db8::1");
        $types = $this->createMock(TypeListInterface::class);
        $types->expects(self::once())->method('cleanType')->with('config');
        $settings = new Settings($config, $writer, $types);
        self::assertSame('10.0.0.0/8', $settings->trustedProxyNetworks());
        $settings->setTrustedProxyNetworks('192.0.2.5/24, 2001:DB8::1');
    }

    public function testInvalidProxyNetworkIsNotSaved(): void
    {
        $writer = $this->createMock(WriterInterface::class);
        $writer->expects(self::never())->method('save');
        $settings = new Settings($this->createMock(ScopeConfigInterface::class), $writer,
            $this->createMock(TypeListInterface::class));
        $this->expectException(\InvalidArgumentException::class);
        $settings->setTrustedProxyNetworks('10.0.0.0/99');
    }
}
