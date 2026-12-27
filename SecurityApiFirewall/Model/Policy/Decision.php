<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Policy;

class Decision
{
    public function __construct(private bool $allowed, private string $reason, private int $httpStatus,
        private ?int $retryAfter = null)
    {
    }

    public function isAllowed(): bool { return $this->allowed; }
    public function reason(): string { return $this->reason; }
    public function httpStatus(): int { return $this->httpStatus; }
    public function retryAfter(): ?int { return $this->retryAfter; }
}
