<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Policy;

class RequestContext
{
    public function __construct(private string $protocol, private string $template, private string $method,
        private bool $anonymousRoute = false, private bool $guestActor = false,
        private ?string $peerIp = null, private ?string $forwardedFor = null,
        private ?int $actorType = null, private ?int $actorId = null)
    {
    }

    public function protocol(): string { return $this->protocol; }
    public function template(): string { return $this->template; }
    public function method(): string { return $this->method; }
    public function isAnonymousRoute(): bool { return $this->anonymousRoute; }
    public function isGuestActor(): bool { return $this->guestActor; }
    public function peerIp(): ?string { return $this->peerIp; }
    public function forwardedFor(): ?string { return $this->forwardedFor; }
    public function actorType(): ?int { return $this->actorType; }
    public function actorId(): ?int { return $this->actorId; }
}
