<?php
declare(strict_types=1);

namespace MSS\Security\Model\License;

interface RemoteClientInterface
{
    /** Client implementations must use verified HTTPS and bounded timeouts. */
    public function validate(string $key, string $installationId, string $version): array;
}
