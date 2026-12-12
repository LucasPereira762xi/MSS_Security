<?php
declare(strict_types=1);

namespace MSS\Security\Block\Adminhtml;

use Magento\Backend\Block\Template;
use MSS\Security\Model\RecordInput;
use MSS\Security\Model\RecordRepository;

class Notifications extends Template
{
    private RecordRepository $records;
    private RecordInput $input;

    public function __construct(Template\Context $context, RecordRepository $records, RecordInput $input, array $data = [])
    {
        parent::__construct($context, $data);
        $this->records = $records;
        $this->input = $input;
    }

    public function listing(): array
    {
        $page = $this->input->filters(['page' => $this->getRequest()->getParam('page')])['page'];
        return $this->records->notifications($page);
    }

    public function pageUrl(int $page): string
    {
        return $this->getUrl('mss_security/notifications/index', ['page' => $page]);
    }
}
