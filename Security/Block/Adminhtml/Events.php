<?php
declare(strict_types=1);

namespace MSS\Security\Block\Adminhtml;

use Magento\Backend\Block\Template;
use MSS\Security\Model\RecordInput;
use MSS\Security\Model\RecordRepository;

class Events extends Template
{
    private RecordRepository $records;
    private RecordInput $input;

    public function __construct(Template\Context $context, RecordRepository $records, RecordInput $input, array $data = [])
    {
        parent::__construct($context, $data);
        $this->records = $records;
        $this->input = $input;
    }

    public function filters(): array
    {
        return $this->input->filters($this->getRequest()->getParams());
    }

    public function listing(): array
    {
        return $this->records->events($this->filters());
    }

    public function pageUrl(int $page): string
    {
        $filters = $this->filters();
        $filters['page'] = $page;
        return $this->getUrl('mss_security/events/index', $filters);
    }
}
