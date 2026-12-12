<?php

declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use DOMDocument;
use DOMXPath;
use Magento\Config\Model\Config\Structure\Element\Iterator;
use Magento\Config\Model\Config\Structure\Element\Section;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Module\Manager;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;

class SystemConfigurationTest extends TestCase
{
    public function testMssSectionsKeepNativeConfigurationAndGlobalFlags(): void
    {
        $xml = $this->loadSystemXml();
        self::assertSame(1, $xml->query('/config/system/tab[@id="mss"]')->length);
        self::assertSame('MSS_Security::config', $xml->evaluate('string(/config/system/section[@id="mss"]/resource)'));
        self::assertSame('MSS_Security::config', $xml->evaluate('string(/config/system/section[@id="mss_general"]/resource)'));
        self::assertSame('1', $xml->evaluate('string(/config/system/section[@id="mss_general"]/group[@id="security_settings"]/field[@id="overview_enabled"]/@showInDefault)'));
        self::assertSame('0', $xml->evaluate('string(/config/system/section[@id="mss_general"]/group[@id="security_settings"]/field[@id="overview_enabled"]/@showInWebsite)'));
        self::assertSame('0', $xml->evaluate('string(/config/system/section[@id="mss_general"]/group[@id="security_settings"]/field[@id="score_enabled"]/@showInStore)'));
        self::assertSame('mss_security/general/overview_enabled', $xml->evaluate('string(/config/system/section[@id="mss_general"]/group[@id="security_settings"]/field[@id="overview_enabled"]/config_path)'));
        self::assertSame('mss_security/general/score_enabled', $xml->evaluate('string(/config/system/section[@id="mss_general"]/group[@id="security_settings"]/field[@id="score_enabled"]/config_path)'));
    }

    public function testLicenseKeyUsesEncryptedMaskedStorage(): void
    {
        $xml = $this->loadSystemXml();
        $path = '/config/system/section[@id="mss_general"]/group[@id="license"]/field[@id="key"]';
        self::assertSame('obscure', $xml->evaluate("string($path/@type)"));
        self::assertSame('Magento\\Config\\Model\\Config\\Backend\\Encrypted', $xml->evaluate("string($path/backend_model)"));
        self::assertSame('0', $xml->evaluate("string($path/@showInWebsite)"));
        self::assertSame('0', $xml->evaluate("string($path/@showInStore)"));
    }

    public function testBothSectionsRespectTheAdministrativeAcl(): void
    {
        $xml = $this->loadSystemXml();
        $storeManager = $this->createMock(StoreManagerInterface::class);
        $moduleManager = $this->getMockBuilder(Manager::class)->disableOriginalConstructor()->getMock();
        $children = $this->getMockBuilder(Iterator::class)->disableOriginalConstructor()->getMock();

        foreach (['mss', 'mss_general'] as $id) {
            $resource = $xml->evaluate("string(/config/system/section[@id='$id']/resource)");
            foreach ([false, true] as $granted) {
                $authorization = $this->createMock(AuthorizationInterface::class);
                $authorization->expects(self::once())->method('isAllowed')->with('MSS_Security::config')->willReturn($granted);
                $section = new Section($storeManager, $moduleManager, $children, $authorization);
                $section->setData(['resource' => $resource], 'default');
                self::assertSame($granted, $section->isAllowed());
            }
        }
    }

    private function loadSystemXml(): DOMXPath
    {
        $file = __DIR__ . '/../../etc/adminhtml/system.xml';
        self::assertFileExists($file);
        $document = new DOMDocument();
        self::assertTrue($document->load($file));
        return new DOMXPath($document);
    }
}
