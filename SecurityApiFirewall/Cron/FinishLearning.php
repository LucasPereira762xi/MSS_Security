<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Cron;

use MSS\SecurityApiFirewall\Model\Learning\Session;

class FinishLearning
{
    public function __construct(private Session $session)
    {
    }

    public function execute(): void
    {
        $this->session->finishExpired();
    }
}
