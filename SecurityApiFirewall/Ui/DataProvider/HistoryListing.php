<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\DataProvider;

use Magento\Framework\Api\FilterBuilder;
use Magento\Framework\Api\Search\ReportingInterface;
use Magento\Framework\Api\Search\SearchCriteriaBuilder;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\View\Element\UiComponent\DataProvider\DataProvider;
use MSS\SecurityApiFirewall\Model\History\Report;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;

class HistoryListing extends DataProvider
{
    public function __construct($name, $primaryFieldName, $requestFieldName,
        ReportingInterface $reporting, SearchCriteriaBuilder $searchCriteriaBuilder,
        RequestInterface $request, FilterBuilder $filterBuilder, private Report $report,
        private Clock $clock, array $meta = [], array $data = [])
    {
        parent::__construct($name, $primaryFieldName, $requestFieldName, $reporting,
            $searchCriteriaBuilder, $request, $filterBuilder, $meta, $data);
    }

    public function getData(): array
    {
        $data = parent::getData();
        try {
            $data['history_summary'] = $this->report->summary(24, $this->clock->now());
        } catch (\Throwable $ignored) {
            $data['history_summary'] = ['recorded' => 0, 'dropped' => 0];
            $data['history_error'] = (string) __('Blocked history counts are unavailable.');
        }
        return $data;
    }
}
