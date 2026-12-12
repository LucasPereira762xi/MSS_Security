<?php
declare(strict_types=1);

namespace MSS\Security\Api;

interface IndicatorProviderInterface
{
    /** Return real indicators as arrays with plain-text label and value. */
    public function indicators(): array;
}
