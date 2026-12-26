<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\RateLimit;

class Clock
{
    public function now(): int
    {
        return time();
    }
}
