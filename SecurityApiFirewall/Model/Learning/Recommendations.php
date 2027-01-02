<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Learning;

use Magento\Framework\App\ResourceConnection;
use MSS\SecurityApiFirewall\Model\GraphQl\Catalog;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository as GraphQlPolicies;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;

class Recommendations
{
    public function __construct(private ResourceConnection $resource, private Report $report,
        private Catalog $graphQlCatalog, private RuleRepository $restRates,
        private GraphQlPolicies $graphQlPolicies)
    {
    }

    public function forRun(int $runId): array
    {
        if ($runId < 1) {
            throw new \InvalidArgumentException('Invalid learning run');
        }
        $usage = $this->report->usage($runId);
        $restRates = $this->restRates->snapshot();
        $graphQlPolicies = $this->graphQlPolicies->snapshot();
        $db = $this->resource->getConnection();
        $catalog = $this->resource->getTableName('mss_api_firewall_endpoint');
        $routes = $db->fetchAll($db->select()->distinct()->from($catalog,
            ['route_template', 'http_method'])->where('status = ?', 'present'));
        $result = [];
        foreach ($routes as $route) {
            $template = (string) $route['route_template'];
            $method = (string) $route['http_method'];
            $sample = $usage['rest|' . $template . '|' . $method] ?? [];
            $current = $restRates[$template . '|' . $method] ?? null;
            $this->append($result, $runId, 'rest', $template, $method, $sample, $current);
        }
        foreach ($this->graphQlCatalog->fields() as $field) {
            $template = '/graphql/' . $field;
            $sample = ['success' => 0, 'guest_success' => 0, 'native_failure' => 0,
                'would_block' => 0, 'peak_hour' => 0, 'observed_hours' => 0,
                'first_seen_at' => null, 'last_seen_at' => null, 'integration_ids' => []];
            foreach (['GET', 'POST'] as $method) {
                $part = $usage['graphql|' . $template . '|' . $method] ?? [];
                foreach (['success', 'guest_success', 'native_failure', 'would_block'] as $name) {
                    $sample[$name] += (int) ($part[$name] ?? 0);
                }
                $sample['observed_hours'] = max($sample['observed_hours'], (int) ($part['observed_hours'] ?? 0));
                if (isset($part['first_seen_at'])) {
                    $sample['first_seen_at'] = $sample['first_seen_at'] === null
                        ? (int) $part['first_seen_at'] : min($sample['first_seen_at'], (int) $part['first_seen_at']);
                    $sample['last_seen_at'] = $sample['last_seen_at'] === null
                        ? (int) $part['last_seen_at'] : max($sample['last_seen_at'], (int) $part['last_seen_at']);
                }
                $sample['integration_ids'] = array_values(array_unique(array_merge(
                    $sample['integration_ids'], $part['integration_ids'] ?? [])));
            }
            // The field rule spans both HTTP methods. Total observed success is a safe upper bound
            // on any one hour when GET and POST hourly peaks do not coincide.
            $sample['peak_hour'] = $sample['success'];
            $rule = $graphQlPolicies[$field] ?? [];
            $current = ($rule['max_requests'] ?? 0) > 0 ? [
                'max_requests' => (int) $rule['max_requests'],
                'window_seconds' => (int) $rule['window_seconds']] : null;
            $this->append($result, $runId, 'graphql', $template, '*', $sample, $current);
        }
        usort($result, static fn (array $a, array $b): int => [$a['protocol'], $a['route_template'],
            $a['http_method'], $a['kind']] <=> [$b['protocol'], $b['route_template'],
            $b['http_method'], $b['kind']]);
        return $result;
    }

    private function append(array &$result, int $runId, string $protocol, string $template,
        string $method, array $sample, ?array $current): void
    {
        $success = (int) ($sample['success'] ?? 0);
        $guest = (int) ($sample['guest_success'] ?? 0);
        $common = ['protocol' => $protocol, 'route_template' => $template,
            'http_method' => $method, 'successful_use' => $success,
            'native_failure' => (int) ($sample['native_failure'] ?? 0),
            'guest_success' => $guest, 'current' => $current, 'proposed' => null,
            'first_seen_at' => $sample['first_seen_at'] ?? null,
            'last_seen_at' => $sample['last_seen_at'] ?? null,
            'integration_ids' => $sample['integration_ids'] ?? [], 'actionable' => false];
        if ($success === 0) {
            $result[] = $this->item($runId, $common, 'not_observed');
            return;
        }
        if ($guest > 0) {
            $result[] = $this->item($runId, $common, 'review_guest');
        }
        if ($success >= 20 && (int) ($sample['observed_hours'] ?? 0) >= 2) {
            $proposed = ['max_requests' => min(100000,
                (int) ceil((int) $sample['peak_hour'] * 1.5) + 1), 'window_seconds' => 3600];
            $result[] = $this->item($runId, $common + ['observed_hours' => $sample['observed_hours']],
                'hourly_rate', $proposed);
        }
    }

    private function item(int $runId, array $common, string $kind, ?array $proposed = null): array
    {
        $common['kind'] = $kind;
        $common['id'] = hash('sha256', implode('|', [$runId, $common['protocol'],
            $common['route_template'], $common['http_method'], $kind]));
        $common['proposed'] = $proposed;
        $common['actionable'] = $kind === 'hourly_rate';
        return $common;
    }
}
