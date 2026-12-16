<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Plugin\Rest;

use Magento\Framework\Webapi\Rest\Response;
use MSS\SecurityApiFirewall\Model\BlockedRequestException;

class EmptyBlockedResponse
{
    public function aroundSendResponse(Response $subject, callable $proceed): void
    {
        $exceptions = $subject->getException();
        if (count($exceptions) !== 1 || !$exceptions[0] instanceof BlockedRequestException) {
            $proceed();
            return;
        }

        $subject->setHttpResponseCode($exceptions[0]->getHttpCode());
        $subject->clearBody();
        $subject->sendHeaders();
        $subject->sendContent();
    }
}
