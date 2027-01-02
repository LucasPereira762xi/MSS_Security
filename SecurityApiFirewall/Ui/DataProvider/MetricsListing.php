<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Ui\DataProvider;

use Magento\Framework\Api\FilterBuilder;
use Magento\Framework\Api\Search\ReportingInterface;
use Magento\Framework\Api\Search\SearchCriteriaBuilder;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\View\Element\UiComponent\DataProvider\DataProvider;
use MSS\SecurityApiFirewall\Model\Metrics\Report;
use MSS\SecurityApiFirewall\Model\RateLimit\Clock;
use MSS\SecurityApiFirewall\Model\Settings;

class MetricsListing extends DataProvider
{
    public function __construct($name, $primaryFieldName, $requestFieldName,
        ReportingInterface $reporting, SearchCriteriaBuilder $searchCriteriaBuilder,
        RequestInterface $request, FilterBuilder $filterBuilder, private Report $report,
        private Clock $clock, private Settings $settings, array $meta = [], array $data = [])
    {
        parent::__construct($name, $primaryFieldName, $requestFieldName, $reporting,
            $searchCriteriaBuilder, $request, $filterBuilder, $meta, $data);
    }

    public function getData(): array
    {
        $criteria = $this->getSearchCriteria();
        $hours = 24;
        $protocol = null;
        foreach ($criteria->getFilterGroups() as $group) {
            foreach ($group->getFilters() as $filter) {
                if ($filter->getField() === 'period' && in_array((int) $filter->getValue(), [24, 168, 720], true)) {
                    $hours = (int) $filter->getValue();
                } elseif ($filter->getField() === 'protocol' && in_array($filter->getValue(), ['rest', 'graphql'], true)) {
                    $protocol = (string) $filter->getValue();
                }
            }
        }
        $result = ['items' => [], 'totalRecords' => 0, 'hours' => $hours, 'protocol' => $protocol,
            'monitoring' => $this->settings->isMonitoringEnabled(),
            'graphql_enabled' => $this->settings->isGraphQlEnabled(),
            'observe' => $this->settings->isObserve(), 'error' => null];
        try {
            $now = $this->clock->now();
            $summary = $this->report->summary($hours, $now, $protocol);
            $total = $summary['total'];
            $summary['block_rate'] = $total ? round(100 * $summary['mss_blocked'] / $total, 1) : 0.0;
            $summary['would_rate'] = $total ? round(100 * $summary['would_block'] / $total, 1) : 0.0;
            $summary['last_seen_utc'] = $summary['last_seen_at'] === null ? null
                : gmdate('Y-m-d H:i:s', $summary['last_seen_at']);
            $result['summary'] = $summary;
            $result['totalRecords'] = $this->report->endpointCount($hours, $now, $protocol);
            $page = max(1, $criteria->getCurrentPage() ?: 1);
            $size = max(1, min(100, $criteria->getPageSize() ?: 20));
            foreach ($this->report->topEndpoints($hours, $now, $page, $size, $protocol) as $row) {
                $row['entity_id'] = hash('sha256', $row['protocol'] . "\0" . $row['route_template'] . "\0" . $row['http_method']);
                $row['last_seen_utc'] = gmdate('Y-m-d H:i:s', $row['last_seen_at']);
                $result['items'][] = $row;
            }
        } catch (\Throwable $ignored) {
            $result['error'] = (string) __('Metrics are unavailable. Check the schema installation and database.');
        }
        return $result;
    }
}
