<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Block\Adminhtml;

use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Data\Form\FormKey;
use Magento\Framework\View\Element\Template;
use MSS\SecurityApiFirewall\Model\Learning\Applier;
use MSS\SecurityApiFirewall\Model\Learning\Recommendations;
use MSS\SecurityApiFirewall\Model\Learning\Report;
use MSS\SecurityApiFirewall\Model\Learning\Session;

class Learning extends Template
{
    public function __construct(Template\Context $context, private Session $session,
        private Report $report, private Recommendations $recommendations, private Applier $applier,
        private AuthorizationInterface $authorization, private FormKey $formKey, array $data = [])
    {
        parent::__construct($context, $data);
    }

    public function canManage(): bool { return $this->authorization->isAllowed('MSS_SecurityApiFirewall::learning_manage'); }
    public function formKey(): string { return $this->formKey->getFormKey(); }
    public function page(): int { return max(1, min(10000, (int) $this->getRequest()->getParam('p', 1))); }
    public function currentHash(?array $current): string { return Applier::currentHash($current); }

    public function run(): array
    {
        $id = filter_var($this->getRequest()->getParam('run_id'), FILTER_VALIDATE_INT);
        if ($id && $id > 0) {
            $run = $this->session->run($id);
            if (isset($run['run_id'])) {
                return $run;
            }
        }
        return $this->session->status();
    }

    public function latestRun(): array { return $this->session->status(); }
    public function recentRuns(): array { return $this->session->recent(); }

    public function summary(int $runId): array { return $this->report->summary($runId); }
    public function sampleRows(int $runId): array { return $this->report->rows($runId, $this->page(), 20); }
    public function suggestions(int $runId): array { return $this->recommendations->forRun($runId); }
    public function applications(int $runId): array { return $this->applier->applications($runId); }
}
