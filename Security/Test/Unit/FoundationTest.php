<?php

declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use DOMDocument;
use DOMXPath;
use Magento\Framework\App\Config\ScopeConfigInterface;
use MSS\Security\Model\Settings;
use MSS\Security\Model\Version;
use PHPUnit\Framework\TestCase;

class FoundationTest extends TestCase
{
    private const MODULE_PATH = __DIR__ . '/../..';

    public function testModuleRegistersIndependentlyWithoutChildDependencies(): void
    {
        $registration = self::MODULE_PATH . '/registration.php';
        self::assertFileExists($registration);
        self::assertStringContainsString('MSS_Security', (string) file_get_contents($registration));

        $xml = $this->loadXml('etc/module.xml');
        self::assertSame('MSS_Security', (string) (new DOMXPath($xml))->evaluate('string(/config/module/@name)'));
        self::assertSame(0, (new DOMXPath($xml))->query('/config/module/sequence/module')->length);
        self::assertSame(0, (new DOMXPath($xml))->query('/config/module/@setup_version')->length);
    }

    public function testDefaultFlagsAndAdministrativeAclExist(): void
    {
        $config = new DOMXPath($this->loadXml('etc/config.xml'));
        self::assertSame('1', (string) $config->evaluate('string(/config/default/mss_security/general/overview_enabled)'));
        self::assertSame('0', (string) $config->evaluate('string(/config/default/mss_security/general/score_enabled)'));

        $acl = new DOMXPath($this->loadXml('etc/acl.xml'));
        self::assertSame(1, $acl->query('/config/acl/resources/resource[@id="Magento_Backend::admin"]/resource[@id="MSS_Security::admin"]')->length);
        self::assertSame(1, $acl->query('//resource[@id="MSS_Security::admin"]/resource[@id="MSS_Security::config"]')->length);
    }

    public function testFlagsReadInstallationScope(): void
    {
        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->expects(self::exactly(2))->method('isSetFlag')->willReturnMap([
            ['mss_security/general/overview_enabled', ScopeConfigInterface::SCOPE_TYPE_DEFAULT, null, true],
            ['mss_security/general/score_enabled', ScopeConfigInterface::SCOPE_TYPE_DEFAULT, null, false],
        ]);

        $settings = new Settings($scopeConfig, $this->createMock(\Psr\Log\LoggerInterface::class));
        self::assertTrue($settings->isOverviewEnabled());
        self::assertFalse($settings->isScoreEnabled());
    }

    public function testInstalledVersionHasItsOwnSource(): void
    {
        self::assertMatchesRegularExpression('/^\d+\.\d+\.\d+$/', Version::NUMBER);
    }

    private function loadXml(string $path): DOMDocument
    {
        $file = self::MODULE_PATH . '/' . $path;
        self::assertFileExists($file);
        $xml = new DOMDocument();
        self::assertTrue($xml->load($file));
        return $xml;
    }
}
