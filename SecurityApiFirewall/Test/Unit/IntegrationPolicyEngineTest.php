<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Authorization\Model\UserContextInterface;
use MSS\SecurityApiFirewall\Model\Policy\Engine;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;
use MSS\SecurityApiFirewall\Model\Settings;
use PHPUnit\Framework\TestCase;

class IntegrationPolicyEngineTest extends TestCase
{
    public function testAllowedIntegrationUsesNativeAcl(): void
    {
        $decision = $this->engine(['mode' => 'allowlist', 'ids' => [7], 'integration_only' => false])
            ->evaluate($this->context(UserContextInterface::USER_TYPE_INTEGRATION, 7));
        self::assertTrue($decision->isAllowed());
        self::assertSame('no_mss_veto', $decision->reason());
    }

    public function testUnlistedIntegrationDenied(): void
    {
        $decision = $this->engine(['mode' => 'allowlist', 'ids' => [7], 'integration_only' => false])
            ->evaluate($this->context(UserContextInterface::USER_TYPE_INTEGRATION, 8));
        self::assertFalse($decision->isAllowed());
        self::assertSame('integration_denied', $decision->reason());
        self::assertSame(403, $decision->httpStatus());
    }

    public function testCustomerWithSameNumericIdNotTreatedAsIntegration(): void
    {
        $decision = $this->engine(['mode' => 'allowlist', 'ids' => [7], 'integration_only' => false])
            ->evaluate($this->context(UserContextInterface::USER_TYPE_CUSTOMER, 7));
        self::assertTrue($decision->isAllowed());
    }

    public function testIntegrationOnlyRejectsOtherActors(): void
    {
        $engine = $this->engine(['mode' => 'any', 'ids' => [], 'integration_only' => true]);
        self::assertSame('integration_denied', $engine->evaluate(
            $this->context(UserContextInterface::USER_TYPE_CUSTOMER, 7))->reason());
        self::assertSame('integration_denied', $engine->evaluate($this->context(null, null))->reason());
    }

    public function testRevokedIntegrationNeverAuthorizedByFirewall(): void
    {
        $decision = $this->engine(['mode' => 'allowlist', 'ids' => [7], 'integration_only' => false], false)
            ->evaluate($this->context(UserContextInterface::USER_TYPE_INTEGRATION, 7));
        self::assertSame('integration_denied', $decision->reason());
    }

    public function testMissingIntegrationIdCannotPassAllowlist(): void
    {
        $decision = $this->engine(['mode' => 'allowlist', 'ids' => [7], 'integration_only' => false])
            ->evaluate($this->context(UserContextInterface::USER_TYPE_INTEGRATION, null));
        self::assertSame('integration_denied', $decision->reason());
    }

    public function testEndpointDenyPrecedesIntegrationAllowlist(): void
    {
        $decision = $this->engine(['mode' => 'allowlist', 'ids' => [7], 'integration_only' => false], true,
            ['/V1/test' => false])->evaluate($this->context(UserContextInterface::USER_TYPE_INTEGRATION, 7));
        self::assertSame('endpoint_disabled', $decision->reason());
    }

    public function testEndpointAndMethodRulesCheckActiveStatusOnce(): void
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $repository = new class extends Repository {
            public int $statusChecks = 0;
            public function __construct() {}
            public function snapshot(): array { return []; }
            public function methodSnapshot(): array { return []; }
            public function ipSnapshot(): array { return []; }
            public function integrationSnapshot(): array
            {
                return [
                    '/V1/test|*' => ['mode' => 'any', 'ids' => [], 'integration_only' => false],
                    '/V1/test|GET' => ['mode' => 'allowlist', 'ids' => [7], 'integration_only' => false],
                ];
            }
            public function isActiveIntegration(int $id): bool
            {
                ++$this->statusChecks;
                return true;
            }
        };
        self::assertTrue((new Engine($settings, $repository))->evaluate(
            $this->context(UserContextInterface::USER_TYPE_INTEGRATION, 7))->isAllowed());
        self::assertSame(1, $repository->statusChecks);
    }

    private function context(?int $type, ?int $id): RequestContext
    {
        return new RequestContext('rest', '/V1/test', 'GET', false, false, null, null, $type, $id);
    }

    private function engine(array $rule, bool $active = true, array $endpoints = []): Engine
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnabled')->willReturn(true);
        $repository = new class($rule, $active, $endpoints) extends Repository {
            public function __construct(private array $rule, private bool $active, private array $endpoints) {}
            public function snapshot(): array { return $this->endpoints; }
            public function methodSnapshot(): array { return []; }
            public function ipSnapshot(): array { return []; }
            public function integrationSnapshot(): array { return ['/V1/test|*' => $this->rule]; }
            public function isActiveIntegration(int $id): bool { return $this->active; }
        };
        return new Engine($settings, $repository);
    }
}
