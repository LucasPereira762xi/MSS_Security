<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\Webapi\Rest\Response;
use MSS\SecurityApiFirewall\Model\BlockedRequestException;
use MSS\SecurityApiFirewall\Plugin\Rest\EmptyBlockedResponse;
use PHPUnit\Framework\TestCase;

class EmptyBlockedResponseTest extends TestCase
{
    public function testBlockedRequestSendsOnlyForbiddenStatusAndEmptyBody(): void
    {
        $response = $this->getMockBuilder(Response::class)->disableOriginalConstructor()->onlyMethods(
            ['getException', 'setHttpResponseCode', 'clearBody', 'sendHeaders', 'sendContent']
        )->getMock();
        $response->method('getException')->willReturn([new BlockedRequestException(__('Forbidden'), 0, 403)]);
        $response->expects(self::once())->method('setHttpResponseCode')->with(403);
        $response->expects(self::once())->method('clearBody');
        $response->expects(self::once())->method('sendHeaders');
        $response->expects(self::once())->method('sendContent');

        $proceeded = false;
        (new EmptyBlockedResponse())->aroundSendResponse($response, static function () use (&$proceeded): void {
            $proceeded = true;
        });
        self::assertFalse($proceeded);
    }

    public function testUnrelatedExceptionUsesMagentoRendering(): void
    {
        $response = $this->getMockBuilder(Response::class)->disableOriginalConstructor()->onlyMethods(
            ['getException']
        )->getMock();
        $response->method('getException')->willReturn([new \RuntimeException('Other error')]);
        $proceeded = false;
        (new EmptyBlockedResponse())->aroundSendResponse($response, static function () use (&$proceeded): void {
            $proceeded = true;
        });
        self::assertTrue($proceeded);
    }
}
