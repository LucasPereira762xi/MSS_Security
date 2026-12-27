<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class ObserveEngineTest extends TestCase
{
    public function testObserveEvaluatesPolicyWithMasterSwitchOff(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(false);
        $repository = $this->createMock(Repository::class);
        $repository->method('snapshot')->willReturn(['/V1/test' => false]);
        $context = new RequestContext('rest', '/V1/test', 'GET', true, true, null, null, null, null);
        $engine = new Engine($settings, $repository);
        self::assertTrue($engine->evaluate($context)->isAllowed());
        self::assertSame('endpoint_disabled', $engine->evaluate($context, true)->reason());
    }
}
