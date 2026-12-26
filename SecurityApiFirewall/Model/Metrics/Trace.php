<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Metrics;

use MSS\SecurityApiFirewall\Model\Policy\Decision;
use MSS\SecurityApiFirewall\Model\Policy\RequestContext;

class Trace
{
    private ?RequestContext $context = null;
    private ?Decision $decision = null;
    private bool $observe = false;

    public function reset(): void
    {
        $this->context = null;
        $this->decision = null;
        $this->observe = false;
    }

    public function capture(RequestContext $context, Decision $decision, bool $observe): void
    {
        if ($this->decision !== null) {
            return;
        }
        $this->context = $context;
        $this->decision = $decision;
        $this->observe = $observe;
    }

    public function context(): ?RequestContext
    {
        return $this->context;
    }

    public function result(bool $nativeFailure): string
    {
        if ($this->observe && $nativeFailure) {
            return 'native_failure';
        }
        if ($this->decision !== null && !$this->decision->isAllowed()) {
            return $this->observe ? 'would_block' : 'mss_blocked';
        }
        return $nativeFailure ? 'native_failure' : 'allowed';
    }
}
