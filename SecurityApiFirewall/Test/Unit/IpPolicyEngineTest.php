<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class IpPolicyEngineTest extends TestCase
{
    public function testGlobalAndLocalListsIntersect(): void
    {
        $engine = $this->engine([
            'global' => ['192.0.2.0/24'],
            '/V1/test|*' => ['192.0.2.0/25'],
            '/V1/test|GET' => ['192.0.2.64/26'],
        ]);
        self::assertTrue($engine->evaluate($this->context('192.0.2.65'))->isAllowed());
        self::assertSame('ip_not_allowed', $engine->evaluate($this->context('192.0.2.2'))->reason());
        self::assertSame('ip_not_allowed', $engine->evaluate($this->context('192.0.2.200'))->reason());
    }

    public function testSpoofedForwardedHeaderCannotPassAllowlist(): void
    {
        $engine = $this->engine(['global' => ['192.0.2.0/24']], '10.0.0.0/8');
        $decision = $engine->evaluate($this->context('198.51.100.9', '192.0.2.8'));
        self::assertSame('ip_not_allowed', $decision->reason());
        self::assertSame(403, $decision->httpStatus());
    }

    public function testMalformedTrustedChainAndUnknownPeerAreDenied(): void
    {
        $engine = $this->engine(['global' => ['192.0.2.0/24']], '10.0.0.0/8');
        self::assertSame('ip_not_allowed', $engine->evaluate($this->context('10.0.0.2', 'bad, 192.0.2.8'))->reason());
        self::assertSame('ip_not_allowed', $engine->evaluate($this->context(null))->reason());
        self::assertTrue($engine->evaluate($this->context('10.0.0.2', '192.0.2.8'))->isAllowed());
    }

    public function testWhitelistDoesNotBypassEndpointDenyOrAcl(): void
    {
        $engine = $this->engine(['global' => ['192.0.2.0/24']], '', ['/V1/test' => false]);
        self::assertSame('endpoint_disabled', $engine->evaluate($this->context('192.0.2.1'))->reason());
        self::assertSame('no_mss_veto', $this->engine(['global' => ['192.0.2.0/24']])
            ->evaluate($this->context('192.0.2.1'))->reason());
    }

    private function context(?string $peer, ?string $forwarded = null): RequestContext
    {
        return new RequestContext('rest', '/V1/test', 'GET', false, false, $peer, $forwarded);
    }

    private function engine(array $ipPolicies, string $proxies = '', array $endpoints = []): Engine
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $settings->method('trustedProxyNetworks')->willReturn($proxies);
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn($endpoints);
        $repository->method('methodSnapshot')->willReturn([]);
        $repository->method('ipSnapshot')->willReturn($ipPolicies);
        return new Engine($settings, $repository);
    }
}
