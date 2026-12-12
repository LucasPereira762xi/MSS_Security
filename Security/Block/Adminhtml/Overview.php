<?php
declare(strict_types=1);

namespace MSS\Security\Block\Adminhtml;

use Magento\Backend\Block\Template;
use MSS\Security\Model\OverviewData;

class Overview extends Template
{
    private OverviewData $overview;

    public function __construct(Template\Context $context, OverviewData $overview, array $data = [])
    {
        parent::__construct($context, $data);
        $this->overview = $overview;
    }

    public function indicators(): array
    {
        return $this->overview->indicators();
    }
}
