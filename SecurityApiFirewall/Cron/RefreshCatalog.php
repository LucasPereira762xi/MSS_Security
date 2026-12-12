<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Cron;

use MSS\SecurityApiFirewall\Model\EndpointCatalog;
use MSS\SecurityApiFirewall\Model\RefreshFailureReporter;

class RefreshCatalog
{
    private EndpointCatalog $catalog;
    private RefreshFailureReporter $reporter;

    public function __construct(EndpointCatalog $catalog, RefreshFailureReporter $reporter)
    {
        $this->catalog = $catalog;
        $this->reporter = $reporter;
    }

    public function execute(): void
    {
        try {
            $this->catalog->refresh();
        } catch (\Throwable $exception) {
            $this->reporter->report($exception);
        }
    }
}
