<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Block\Adminhtml;

use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Data\Form\FormKey;
use Magento\Framework\View\Element\Template;
use MSS\SecurityApiFirewall\Model\GraphQl\Catalog;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository;
use MSS\SecurityApiFirewall\Model\Settings;

class GraphQl extends Template
{
    private ?array $allFields = null;
    private ?array $policies = null;

    public function __construct(Template\Context $context, private Catalog $catalog,
        private PolicyRepository $repository, private Settings $settings,
        private AuthorizationInterface $authorization, private FormKey $formKey, array $data = [])
    {
        parent::__construct($context, $data);
    }

    public function enabled(): bool { return $this->settings->isGraphQlEnabled(); }
    public function canManage(): bool { return $this->authorization->isAllowed('MSS_SecurityApiFirewall::graphql_manage'); }
    public function formKey(): string { return $this->formKey->getFormKey(); }

    public function fields(): array
    {
        return array_slice($this->allFields(), ($this->page() - 1) * 20, 20);
    }

    public function page(): int
    {
        return max(1, min(10000, (int) $this->getRequest()->getParam('p', 1)));
    }

    public function pageCount(): int
    {
        return max(1, (int) ceil(count($this->allFields()) / 20));
    }

    public function policy(string $field): array
    {
        if ($this->policies === null) {
            $this->policies = $this->repository->snapshot();
        }
        return $this->policies[$field] ?? [];
    }

    private function allFields(): array
    {
        if ($this->allFields === null) {
            $fields = $this->catalog->fields();
            $filter = trim((string) $this->getRequest()->getParam('field', ''));
            $this->allFields = $filter === '' ? $fields : array_values(array_filter($fields,
                fn (string $field) => stripos($field, substr($filter, 0, 80)) !== false));
        }
        return $this->allFields;
    }
}
