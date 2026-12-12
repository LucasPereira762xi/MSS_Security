<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Block\Adminhtml;

use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Data\Form\FormKey;
use Magento\Framework\View\Element\Template;
use MSS\SecurityApiFirewall\Model\CatalogFilters;
use MSS\SecurityApiFirewall\Model\EndpointCatalog;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Settings;

class Endpoints extends Template
{
    private EndpointCatalog $catalog;
    private CatalogFilters $filters;
    private AuthorizationInterface $authorization;
    private FormKey $formKey;
    private Repository $policies;
    private Settings $settings;

    public function __construct(Template\Context $context, EndpointCatalog $catalog, CatalogFilters $filters,
        AuthorizationInterface $authorization, FormKey $formKey, Repository $policies, Settings $settings,
        array $data = [])
    {
        parent::__construct($context, $data);
        $this->catalog = $catalog;
        $this->filters = $filters;
        $this->authorization = $authorization;
        $this->formKey = $formKey;
        $this->policies = $policies;
        $this->settings = $settings;
    }

    public function filters(): array
    {
        return $this->filters->parse($this->getRequest()->getParams());
    }

    public function listing(): array
    {
        return $this->catalog->listing($this->filters());
    }

    public function canRefresh(): bool
    {
        return $this->authorization->isAllowed('MSS_SecurityApiFirewall::refresh');
    }

    public function canManage(): bool
    {
        return $this->authorization->isAllowed('MSS_SecurityApiFirewall::manage');
    }

    public function firewallEnabled(): bool
    {
        return $this->settings->isEnabled();
    }

    public function policies(): array
    {
        return $this->policies->snapshot();
    }

    public function methodPolicies(): array
    {
        return $this->policies->methodSnapshot();
    }

    public function formKey(): string
    {
        return $this->formKey->getFormKey();
    }

    public function pageUrl(int $page): string
    {
        $filters = $this->filters();
        $filters['page'] = $page;
        return $this->getUrl('mss_api_firewall/endpoint/index', $filters);
    }
}
