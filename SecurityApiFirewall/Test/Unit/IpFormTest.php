<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\RequestInterface;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Ui\DataProvider\IpForm;
use PHPUnit\Framework\TestCase;

class IpFormTest extends TestCase
{
    public function testMethodEditorLoadsOnlyItsSavedRule(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->method('ipSnapshot')->willReturn([
            'global' => ['10.0.0.0/8'], '/V1/test|GET' => ['2001:db8::/32'],
        ]);
        $form = $this->form(['ip_scope' => 'method', 'template' => '/V1/test', 'method' => 'GET'], $repository);
        $data = $form->getData()[1];
        self::assertSame('ip_policy', $data['scope']);
        self::assertSame('allowlist', $data['mode']);
        self::assertSame('2001:db8::/32', $data['networks']);
        self::assertSame('/V1/test', $data['template']);
        self::assertSame('GET', $data['method']);
        self::assertFalse($form->getMeta()['ip_settings']['children']['ip_address']['arguments']['data']['config']['visible']);
    }

    public function testProxyEditorUsesProxyConfigWithoutPolicySnapshot(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::never())->method('ipSnapshot');
        $settings = $this->createMock(Settings::class);
        $settings->method('trustedProxyNetworks')->willReturn('192.0.2.0/24');
        $form = $this->form(['type' => 'proxy'], $repository, $settings);
        self::assertSame('ip_proxy', $form->getData()[1]['scope']);
        self::assertSame('192.0.2.0/24', $form->getData()[1]['networks']);
        self::assertFalse($form->getMeta()['ip_settings']['children']['mode']['arguments']['data']['config']['visible']);
    }

    public function testPreviewShowsOnlyIpFieldAndKeepsRouteContext(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->expects(self::never())->method('ipSnapshot');
        $form = $this->form(['type' => 'test', 'ip_scope' => 'endpoint', 'template' => '/V1/test'], $repository);
        self::assertSame('ip_test', $form->getData()[1]['scope']);
        self::assertSame('/V1/test', $form->getData()[1]['template']);
        self::assertFalse($form->getMeta()['ip_settings']['children']['networks']['arguments']['data']['config']['visible']);
        self::assertTrue($form->getMeta()['ip_settings']['children']['ip_address']['arguments']['data']['config']['visible']);
    }

    private function form(array $params, Repository $repository, ?Settings $settings = null): IpForm
    {
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(
            static fn ($key, $default = null) => $params[$key] ?? $default);
        return new IpForm('ip_form', 'id', 'id', $request, $repository,
            $settings ?? $this->createMock(Settings::class));
    }
}
