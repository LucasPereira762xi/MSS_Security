<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model;

use Magento\Framework\Webapi\Exception;

class BlockedRequestException extends Exception
{
    private ?int $retryAfter = null;

    public function setRetryAfter(int $seconds): void
    {
        $this->retryAfter = $seconds;
    }

    public function retryAfter(): ?int
    {
        return $this->retryAfter;
    }
}
