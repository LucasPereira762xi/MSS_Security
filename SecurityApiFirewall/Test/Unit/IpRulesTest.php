<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\Ip\ClientIpResolver;
use MSS\SecurityApiFirewall\Model\Ip\Networks;
use PHPUnit\Framework\TestCase;

class IpRulesTest extends TestCase
{
    public function testIpv4AndIpv6CidrBoundary(): void
    {
        $networks = Networks::parse("192.0.2.129/25\n2001:db8:1::1/48");
        self::assertSame(['192.0.2.128/25', '2001:db8:1::/48'], $networks);
        self::assertTrue(Networks::contains($networks, '192.0.2.128'));
        self::assertTrue(Networks::contains($networks, '192.0.2.255'));
        self::assertFalse(Networks::contains($networks, '192.0.2.127'));
        self::assertTrue(Networks::contains($networks, '2001:db8:1:ffff::1'));
        self::assertFalse(Networks::contains($networks, '2001:db8:2::1'));
    }

    public function testInvalidAndEmptyActiveListRejected(): void
    {
        foreach (['', '192.0.2.1/33', '2001:db8::/129', '192.0.2.01', '192.0.2.1, bad'] as $input) {
            try {
                Networks::parse($input);
                self::fail('Invalid network accepted: ' . $input);
            } catch (\InvalidArgumentException $expected) {
                self::assertNotSame('', $expected->getMessage());
            }
        }
    }

    public function testSpoofedForwardedHeaderIgnored(): void
    {
        self::assertSame('198.51.100.9', ClientIpResolver::resolve(
            '198.51.100.9', '192.0.2.8', ['10.0.0.0/8']));
    }

    public function testTrustedProxyChainResolvesClientFromRight(): void
    {
        self::assertSame('198.51.100.9', ClientIpResolver::resolve(
            '10.0.0.2', '203.0.113.7, 198.51.100.9, 10.0.0.1', ['10.0.0.0/8']));
    }

    public function testMalformedTrustedChainFailsRestrictedPolicy(): void
    {
        self::assertNull(ClientIpResolver::resolve('10.0.0.2', 'bad, 198.51.100.9', ['10.0.0.0/8']));
        self::assertNull(ClientIpResolver::resolve('10.0.0.2', '', ['10.0.0.0/8']));
        self::assertNull(ClientIpResolver::resolve('not-an-ip', '198.51.100.9', ['10.0.0.0/8']));
    }
}
