<?php
declare(strict_types=1);

namespace MSS\Security\Api;

interface LicenseStatusInterface
{
    /** Public status only: never a key or a signed proof. */
    public function status(): array;
}
