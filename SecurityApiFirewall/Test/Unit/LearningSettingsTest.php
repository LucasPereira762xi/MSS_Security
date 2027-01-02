<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class LearningSettingsTest extends TestCase
{
    public function testLearningAlwaysSimulatesRestEvenWhenObserveSettingIsOff(): void
    {
        $config = $this->createMock(ScopeConfigInterface::class);
        $config->method('isSetFlag')->willReturnCallback(static function (string $path): bool {
            return $path === Settings::LEARNING_ENABLED_PATH;
        });
        $settings = new Settings($config, $this->createMock(WriterInterface::class),
            $this->createMock(TypeListInterface::class));
        self::assertTrue($settings->isObserve());
    }
}
