<?php
declare(strict_types=1);

namespace MSS\Security\Model\License;

final class UnavailableClient implements RemoteClientInterface
{
    public function validate(string $key, string $installationId, string $version): array
    {
        throw new \RuntimeException('License API is not configured');
    }
}
