<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\Policy;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Data\Form\FormKey\Validator as FormKeyValidator;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\Security\Api\RecordPublisherInterface;
use Psr\Log\LoggerInterface;
use Magento\Backend\Model\Auth\Session as AuthSession;

class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_SecurityApiFirewall::manage';

    public function __construct(Action\Context $context, private FormKeyValidator $formKeyValidator,
        private Repository $repository, private Settings $settings,
        private RecordPublisherInterface $publisher, private LoggerInterface $logger,
        private AuthSession $authSession)
    {
        parent::__construct($context);
    }

    public function execute()
    {
        $redirect = $this->resultRedirectFactory->create()->setPath('mss_api_firewall/endpoint/index');
        if (!$this->formKeyValidator->validate($this->getRequest())) {
            $this->messageManager->addErrorMessage(__('Invalid form key. No policy was changed.'));
            return $redirect;
        }
        $enabled = $this->getRequest()->getParam('enabled');
        $scope = $this->getRequest()->getParam('scope');
        if (in_array($scope, ['global', 'endpoint', 'guest_global', 'guest_exception'], true)
            && !in_array($enabled, ['0', '1'], true)) {
            $this->messageManager->addErrorMessage(__('Invalid policy state.'));
            return $redirect;
        }
        try {
            $user = $this->authSession->getUser();
            $actorId = $user ? (int) $user->getId() : null;
            if ($scope === 'global') {
                $this->settings->setEnabled($enabled === '1');
                try {
                    $context = ['actor_type' => 'admin',
                        'metadata' => ['scope' => 'global', 'enabled' => $enabled === '1']];
                    if ($actorId !== null && $actorId > 0) {
                        $context['actor_id'] = $actorId;
                    }
                    $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.endpoint.policy_changed',
                        'API firewall master switch changed', 'info', $context);
                } catch (\Throwable $exception) {
                    $this->logger->warning('API firewall switch event publication failed',
                        ['exception_class' => get_class($exception)]);
                }
            } elseif ($scope === 'guest_global') {
                $this->settings->setGuestDenied($enabled === '1');
                try {
                    $context = ['actor_type' => 'admin',
                        'metadata' => ['deny_guest' => $enabled === '1']];
                    if ($actorId !== null && $actorId > 0) {
                        $context['actor_id'] = $actorId;
                    }
                    $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.guest.policy_changed',
                        'REST guest policy changed', 'info', $context);
                } catch (\Throwable $exception) {
                    $this->logger->warning('API firewall guest switch event publication failed',
                        ['exception_class' => get_class($exception)]);
                }
            } elseif ($scope === 'guest_exception') {
                $template = $this->getRequest()->getParam('template');
                $method = $this->getRequest()->getParam('method');
                if (!is_string($template) || !is_string($method)) {
                    throw new \InvalidArgumentException('Missing guest exception details');
                }
                $this->repository->setGuestException($template, $method, $enabled === '1', $actorId);
            } elseif ($scope === 'endpoint') {
                $template = $this->getRequest()->getParam('template');
                if (!is_string($template)) {
                    throw new \InvalidArgumentException('Missing route template');
                }
                $this->repository->setEndpointEnabled($template, $enabled === '1', $actorId);
            } elseif ($scope === 'method') {
                $template = $this->getRequest()->getParam('template');
                $method = $this->getRequest()->getParam('method');
                $state = $this->getRequest()->getParam('state');
                if (!is_string($template) || !is_string($method) || !is_string($state)) {
                    throw new \InvalidArgumentException('Missing method policy details');
                }
                $this->repository->setMethodPolicy($template, $method, $state, $actorId);
            } else {
                throw new \InvalidArgumentException('Invalid policy scope');
            }
            $this->messageManager->addSuccessMessage(__('API firewall policy saved.'));
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall policy save failed', ['exception_class' => get_class($exception)]);
            $this->messageManager->addErrorMessage(__('Policy could not be saved. Check the route and try again.'));
        }
        return $redirect;
    }
}
