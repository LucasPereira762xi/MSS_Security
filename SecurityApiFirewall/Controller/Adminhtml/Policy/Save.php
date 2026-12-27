<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\Policy;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Data\Form\FormKey\Validator as FormKeyValidator;
use MSS\SecurityApiFirewall\Model\Policy\Repository;
use MSS\SecurityApiFirewall\Model\Settings;
use MSS\SecurityApiFirewall\Model\RateLimit\RuleRepository;
use MSS\Security\Api\RecordPublisherInterface;
use Psr\Log\LoggerInterface;
use Magento\Backend\Model\Auth\Session as AuthSession;

class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_SecurityApiFirewall::manage';

    public function __construct(Action\Context $context, private FormKeyValidator $formKeyValidator,
        private Repository $repository, private Settings $settings,
        private RecordPublisherInterface $publisher, private LoggerInterface $logger,
        private AuthSession $authSession, private ?RuleRepository $rateRules = null)
    {
        parent::__construct($context);
    }

    public function execute()
    {
        $scope = $this->getRequest()->getParam('scope');
        $redirect = $this->resultRedirectFactory->create();
        if ($scope === 'rate_policy') {
            $params = [];
            foreach (['rate_scope', 'template', 'method'] as $key) {
                $value = $this->getRequest()->getParam($key);
                if (is_string($value) && $value !== '') {
                    $params[$key] = $value;
                }
            }
            $redirect->setPath('mss_api_firewall/rate/edit', $params);
        } elseif ($scope === 'integration_policy') {
            $params = [];
            foreach (['integration_scope', 'template', 'method'] as $key) {
                $value = $this->getRequest()->getParam($key);
                if (is_string($value) && $value !== '') {
                    $params[$key] = $value;
                }
            }
            $redirect->setPath('mss_api_firewall/integration/edit', $params);
        } elseif (in_array($scope, ['ip_policy', 'ip_proxy', 'ip_test'], true)) {
            $params = ['type' => ['ip_policy' => 'policy', 'ip_proxy' => 'proxy', 'ip_test' => 'test'][$scope]];
            if ($scope !== 'ip_proxy') {
                foreach (['ip_scope', 'template', 'method'] as $key) {
                    $value = $this->getRequest()->getParam($key);
                    if (is_string($value) && $value !== '') {
                        $params[$key] = $value;
                    }
                }
            }
            $redirect->setPath('mss_api_firewall/ip/edit', $params);
        } else {
            $redirect->setPath('mss_api_firewall/endpoint/index');
        }
        if (!$this->formKeyValidator->validate($this->getRequest())) {
            $this->messageManager->addErrorMessage(__('Invalid form key. No policy was changed.'));
            return $redirect;
        }
        $enabled = $this->getRequest()->getParam('enabled');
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
            } elseif ($scope === 'ip_policy') {
                $ipScope = $this->getRequest()->getParam('ip_scope');
                $template = $this->getRequest()->getParam('template');
                $method = $this->getRequest()->getParam('method');
                $template = $template === '' ? null : $template;
                $method = $method === '' ? null : $method;
                $mode = $this->getRequest()->getParam('mode');
                $networks = $this->getRequest()->getParam('networks');
                if (!is_string($ipScope) || !is_string($mode) || !is_string($networks)
                    || ($template !== null && !is_string($template))
                    || ($method !== null && !is_string($method))) {
                    throw new \InvalidArgumentException('Invalid IP policy details');
                }
                $this->repository->setIpPolicy($ipScope, $template, $method, $mode, $networks, $actorId);
            } elseif ($scope === 'ip_proxy') {
                $networks = $this->getRequest()->getParam('networks');
                if (!is_string($networks)) {
                    throw new \InvalidArgumentException('Invalid proxy configuration');
                }
                $this->settings->setTrustedProxyNetworks($networks);
                try {
                    $context = ['actor_type' => 'admin', 'metadata' => ['scope' => 'trusted_proxies']];
                    if ($actorId !== null && $actorId > 0) {
                        $context['actor_id'] = $actorId;
                    }
                    $this->publisher->publishEvent('MSS_SecurityApiFirewall', 'api.ip.policy_changed',
                        'REST trusted proxy configuration changed', 'info', $context);
                } catch (\Throwable $exception) {
                    $this->logger->warning('API firewall proxy event publication failed',
                        ['exception_class' => get_class($exception)]);
                }
            } elseif ($scope === 'ip_test') {
                $ip = $this->getRequest()->getParam('ip_address');
                $template = $this->getRequest()->getParam('template');
                $method = $this->getRequest()->getParam('method');
                $template = $template === '' ? null : $template;
                $method = $method === '' ? null : $method;
                if (!is_string($ip) || ($template !== null && !is_string($template))
                    || ($method !== null && !is_string($method))) {
                    throw new \InvalidArgumentException('Invalid IP test');
                }
                if ($this->repository->testIp($ip, $template, $method)) {
                    $this->messageManager->addSuccessMessage(__('IP matches the configured allowlists. Other policies and Magento authorization still apply.'));
                } else {
                    $this->messageManager->addWarningMessage(__('IP does not match the configured allowlists.'));
                }
                return $redirect;
            } elseif ($scope === 'rate_policy') {
                $rateScope = $this->getRequest()->getParam('rate_scope');
                $template = $this->getRequest()->getParam('template');
                $method = $this->getRequest()->getParam('method');
                $enabled = $this->getRequest()->getParam('enabled');
                $enabled = is_int($enabled) ? (string) $enabled : $enabled;
                $template = $template === '' ? null : $template;
                $method = $method === '' ? null : $method;
                if ($this->rateRules === null || !is_string($rateScope)
                    || ($template !== null && !is_string($template))
                    || ($method !== null && !is_string($method))
                    || !in_array($enabled, ['0', '1'], true)) {
                    throw new \InvalidArgumentException('Invalid rate policy details');
                }
                $max = null;
                $window = null;
                if ($enabled === '1') {
                    $maxInput = $this->getRequest()->getParam('max_requests');
                    $windowInput = $this->getRequest()->getParam('window_seconds');
                    if (!is_string($maxInput) || !preg_match('/^[1-9][0-9]*$/D', $maxInput)
                        || !is_string($windowInput) || !preg_match('/^[1-9][0-9]*$/D', $windowInput)
                        || filter_var($maxInput, FILTER_VALIDATE_INT) === false
                        || filter_var($windowInput, FILTER_VALIDATE_INT) === false) {
                        throw new \InvalidArgumentException('Invalid rate limits');
                    }
                    $max = (int) $maxInput;
                    $window = (int) $windowInput;
                }
                $this->rateRules->setRule($rateScope, $template, $method, $max, $window, $actorId);
            } elseif ($scope === 'integration_policy') {
                $integrationScope = $this->getRequest()->getParam('integration_scope');
                $template = $this->getRequest()->getParam('template');
                $method = $this->getRequest()->getParam('method');
                $mode = $this->getRequest()->getParam('mode');
                $ids = $this->getRequest()->getParam('integration_ids', []);
                $integrationOnly = $this->getRequest()->getParam('integration_only');
                $integrationOnly = is_int($integrationOnly) ? (string) $integrationOnly : $integrationOnly;
                if (!is_string($integrationScope) || !is_string($template) || !is_string($mode)
                    || ($method !== null && !is_string($method)) || !is_array($ids)
                    || !in_array($integrationOnly, ['0', '1'], true)) {
                    throw new \InvalidArgumentException('Invalid integration policy details');
                }
                $parsedIds = [];
                if ($mode === 'allowlist') {
                    foreach ($ids as $id) {
                        $id = is_int($id) ? (string) $id : $id;
                        if (!is_string($id) || !preg_match('/^[1-9][0-9]*$/D', $id)
                            || filter_var($id, FILTER_VALIDATE_INT) === false) {
                            throw new \InvalidArgumentException('Invalid integration ID');
                        }
                        $parsedIds[] = (int) $id;
                    }
                }
                $this->repository->setIntegrationPolicy($integrationScope, $template,
                    $method === '' ? null : $method, $mode, $parsedIds,
                    $integrationOnly === '1', $actorId);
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
