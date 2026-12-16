<?php
declare(strict_types=1);

namespace MSS\Security\Ui\Column;

use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use Magento\Ui\Component\Listing\Columns\Column;
use MSS\Security\Block\Adminhtml\Notifications;

class NotificationActions extends Column
{
    public function __construct(ContextInterface $context, UiComponentFactory $uiComponentFactory,
        private Notifications $notifications, private UrlInterface $urlBuilder,
        array $components = [], array $data = [])
    {
        parent::__construct($context, $uiComponentFactory, $components, $data);
    }

    public function prepareDataSource(array $dataSource): array
    {
        if (!isset($dataSource['data']['items'])) {
            return $dataSource;
        }
        foreach ($dataSource['data']['items'] as &$item) {
            $actions = [];
            $actionUrl = $this->notifications->actionUrl($item);
            if ($actionUrl !== null) {
                $actions['open'] = ['href' => $actionUrl, 'label' => (string) $item['action_label']];
            }
            if (!(bool) $item['is_read']) {
                $actions['mark_read'] = [
                    'href' => $this->urlBuilder->getUrl('mss_security/notifications/read', ['id' => $item['entity_id']]),
                    'label' => (string) __('Mark read'),
                    'post' => true,
                ];
            }
            $item[$this->getData('name')] = $actions;
        }
        unset($item);
        return $dataSource;
    }
}
