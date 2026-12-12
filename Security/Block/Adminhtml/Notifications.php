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
    public function actionUrl(array $item): ?string
    {
        if (empty($item['action_label']) || empty($item['action_route']) || empty($item['action_resource'])
            || !preg_match('~^[A-Za-z0-9_]+/[A-Za-z0-9_]+/[A-Za-z0-9_]+$~D', $item['action_route'])
            || !preg_match('/^[A-Za-z][A-Za-z0-9_]*::[A-Za-z][A-Za-z0-9_]*$/D', $item['action_resource'])
            || !empty($item['expires_at']) && $item['expires_at'] <= gmdate('Y-m-d H:i:s')
            || !$this->getAuthorization()->isAllowed($item['action_resource'])) {
            return null;
        }
        $params = json_decode($item['action_params'] ?? '{}', true);
        if (!is_array($params)) {
            return null;
        }
        foreach ($params as $key => $value) {
            if (!is_string($key) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,63}$/D', $key)
                || preg_match('/(?:token|secret|key|redirect|auth|pass|cookie|cvv|cvc)/i', $key)
                || in_array(strtolower($key), ['pan', 'uenc', 'url', 'back', 'return'], true)
                || !is_scalar($value) && $value !== null
                || is_string($value) && (str_contains($value, '://') || preg_match('/[?#\\\\]|\.\.|%2e|%2f/i', $value))) {
                return null;
            }
        }
        return $this->getUrl($item['action_route'], $params);
    }
}
