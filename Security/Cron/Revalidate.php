<?php
declare(strict_types=1);

namespace MSS\Security\Cron;

use MSS\Security\Model\License\LicenseManager;

final class Revalidate
{
    private LicenseManager $licenseManager;

    public function __construct(LicenseManager $licenseManager)
    {
        $this->licenseManager = $licenseManager;
    }

    public function execute(): void
    {
        $this->licenseManager->refresh();
    }
}
