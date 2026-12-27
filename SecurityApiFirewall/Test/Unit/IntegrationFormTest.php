<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\RequestInterface;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Ui\DataProvider\IntegrationForm;
use PHPUnit\Framework\TestCase;

class IntegrationFormTest extends TestCase
{
    public function testMethodEditorLoadsItsOwnRule(): void
    {
        $repository = $this->createMock(Repository::class);
        $repository->method('integrationSnapshot')->willReturn([
            '/V1/test|*' => ['mode' => 'allowlist', 'ids' => [8], 'integration_only' => false],
            '/V1/test|GET' => ['mode' => 'allowlist', 'ids' => [7], 'integration_only' => true],
        ]);
        $params = ['integration_scope' => 'method', 'template' => '/V1/test', 'method' => 'GET'];
        $request = $this->createMock(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(
            static fn ($key, $default = null) => $params[$key] ?? $default);
        $form = new IntegrationForm('integration_form', 'id', 'id', $request, $repository);
        self::assertSame([1 => [
            'scope' => 'integration_policy', 'integration_scope' => 'method',
            'template' => '/V1/test', 'method' => 'GET', 'mode' => 'allowlist',
            'integration_ids' => [7], 'integration_only' => '1',
        ]], $form->getData());
    }
}
