<?php

declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\AuthorizationInterface;
use MSS\Security\Model\AppRegistry;
use PHPUnit\Framework\TestCase;

class AppRegistryTest extends TestCase
{
    public function testGeneralStaysFirstAndUnauthorizedAppsAreHidden(): void
    {
        $apps = [
            'alerts' => ['title' => 'Alerts', 'icon' => 'MSS_Alerts::images/icon.svg', 'route' => 'alerts/index', 'resource' => 'MSS_Alerts::view', 'sortOrder' => -10],
            'blocked' => ['title' => 'Blocked', 'icon' => 'MSS_Blocked::images/icon.svg', 'route' => 'blocked/index', 'resource' => 'MSS_Blocked::view', 'sortOrder' => 1],
            'general' => ['title' => 'General', 'icon' => 'MSS_Security::images/general.svg', 'route' => 'admin/system_config/edit/section/mss_general', 'resource' => 'MSS_Security::config', 'sortOrder' => 100],
        ];
        $authorization = $this->createMock(AuthorizationInterface::class);
        $authorization->method('isAllowed')->willReturnCallback(static function (string $resource): bool {
            return $resource !== 'MSS_Blocked::view';
        });

        $registry = new AppRegistry($authorization, $apps);
        self::assertSame(['general', 'alerts'], array_column($registry->getVisibleApps(), 'id'));
    }

    public function testIncompleteRegistrationIsSkipped(): void
    {
        $authorization = $this->createMock(AuthorizationInterface::class);
        $authorization->method('isAllowed')->willReturn(true);
        $registry = new AppRegistry($authorization, [
            'invalid' => ['title' => 'Invalid'],
        ]);
        self::assertSame([], $registry->getVisibleApps());
    }

    public function testExternalDestinationsAndNonLocalIconsAreSkipped(): void
    {
        $authorization = $this->createMock(AuthorizationInterface::class);
        $authorization->method('isAllowed')->willReturn(true);
        $registry = new AppRegistry($authorization, [
            'external' => ['title' => 'External', 'icon' => 'MSS_Security::images/general.svg', 'route' => 'https://example.invalid', 'resource' => 'MSS_Security::config'],
            'remote_icon' => ['title' => 'Remote icon', 'icon' => 'https://example.invalid/icon.svg', 'route' => 'admin/system_config/edit/section/mss_general', 'resource' => 'MSS_Security::config'],
        ]);
        self::assertSame([], $registry->getVisibleApps());
    }
}
