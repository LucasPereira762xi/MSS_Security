<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\App\Action\HttpPostActionInterface;
use MSS\Security\Controller\Adminhtml\License\Validate;
use PHPUnit\Framework\TestCase;

class AdminValidationSurfaceTest extends TestCase
{
    public function testManualValidationRequiresPostAndMssAcl(): void
    {
        self::assertTrue(is_subclass_of(Validate::class, HttpPostActionInterface::class));
        self::assertSame('MSS_Security::config', Validate::ADMIN_RESOURCE);
    }

    public function testCronIsDailyAndUsesTheSameService(): void
    {
        $xml = new \DOMDocument();
        self::assertTrue($xml->load(__DIR__ . '/../../etc/crontab.xml'));
        $xpath = new \DOMXPath($xml);
        self::assertSame('0 3 * * *', $xpath->evaluate('string(/config/group[@id="default"]/job[@name="mss_security_license_revalidate"]/schedule)'));
        self::assertSame('MSS\Security\Cron\Revalidate', $xpath->evaluate('string(/config/group[@id="default"]/job[@name="mss_security_license_revalidate"]/@instance)'));
    }

    public function testManualButtonUsesNativeConfigFormAndInternalPostAction(): void
    {
        $template = file_get_contents(__DIR__ . '/../../view/adminhtml/templates/license-info.phtml');
        self::assertStringContainsString("getUrl('mss_security/license/validate')", $template);
        self::assertStringContainsString('data-mss-action=', $template);
        self::assertStringContainsString('MSS_Security/js/license-validation', $template);
        self::assertStringNotContainsString('formaction=', $template);
        self::assertStringNotContainsString('<form', $template);
        self::assertStringContainsString("last_validated", $template);
    }
}
