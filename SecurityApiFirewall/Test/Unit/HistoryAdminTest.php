<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Controller\Adminhtml\History\Index;
use PHPUnit\Framework\TestCase;

class HistoryAdminTest extends TestCase
{
    public function testHistoryUsesDedicatedAclAndFilterableGrid(): void
    {
        self::assertSame('MSS_SecurityApiFirewall::history', Index::ADMIN_RESOURCE);
        $root = dirname(__DIR__, 2);
        $listing = new \DOMDocument();
        self::assertTrue($listing->load($root . '/view/adminhtml/ui_component/mss_api_firewall_history_listing.xml'));
        $xpath = new \DOMXPath($listing);
        self::assertSame('MSS_SecurityApiFirewall::history', trim($xpath->evaluate('string(//dataSource/aclResource)')));
        foreach (['created_at' => 'dateRange', 'route_template' => 'text', 'http_method' => 'text',
            'protocol' => 'text', 'reason' => 'text'] as $name => $filter) {
            self::assertSame($filter, trim($xpath->evaluate('string(//columns/column[@name="'
                . $name . '"]/settings/filter)')));
        }
        $acl = new \DOMDocument();
        self::assertTrue($acl->load($root . '/etc/acl.xml'));
        self::assertSame(1, (new \DOMXPath($acl))->query('//*[@id="MSS_SecurityApiFirewall::history"]')->length);
        self::assertSame(1, (new \DOMXPath($acl))->query('//*[@id="MSS_SecurityApiFirewall::history" and parent::*[@id="MSS_Security::admin"]]')->length);
    }
}
