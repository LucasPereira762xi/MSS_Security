<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use PHPUnit\Framework\TestCase;

class MetricsUiComponentTest extends TestCase
{
    public function testMetricsPageUsesMagentoUiListingInsteadOfCustomTableTemplate(): void
    {
        $module = dirname(__DIR__, 2);
        $layout = new \DOMDocument();
        $layout->load($module . '/view/adminhtml/layout/mss_api_firewall_metrics_index.xml');
        $xpath = new \DOMXPath($layout);
        self::assertSame(1, $xpath->query('//uiComponent[@name="mss_api_firewall_metrics_listing"]')->length);
        self::assertSame(0, $xpath->query('//block[@template="MSS_SecurityApiFirewall::metrics.phtml"]')->length);
        self::assertFileExists($module . '/view/adminhtml/ui_component/mss_api_firewall_metrics_listing.xml');
    }
}
