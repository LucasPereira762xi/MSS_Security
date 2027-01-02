<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\Learning;

use Magento\Backend\App\Action;
use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Data\Form\FormKey\Validator;
use MSS\SecurityApiFirewall\Model\Learning\Applier;
use MSS\SecurityApiFirewall\Model\Learning\Session;
use Psr\Log\LoggerInterface;

class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_SecurityApiFirewall::learning_manage';

    public function __construct(Action\Context $context, private Validator $formKeyValidator,
        private AuthSession $authSession, private Session $session, private Applier $applier,
        private LoggerInterface $logger)
    {
        parent::__construct($context);
    }

    public function execute()
    {
        $redirect = $this->resultRedirectFactory->create()->setPath('mss_api_firewall/learning/index');
        if (!$this->formKeyValidator->validate($this->getRequest())) {
            $this->messageManager->addErrorMessage(__('Invalid form key. No learning change was made.'));
            return $redirect;
        }
        try {
            $adminId = (int) ($this->authSession->getUser()?->getId() ?? 0);
            if ($adminId < 1) {
                throw new \LogicException('Administrator session unavailable');
            }
            $action = $this->getRequest()->getParam('learning_action');
            if ($action === 'start') {
                $this->session->finishExpired();
                $days = filter_var($this->getRequest()->getParam('days'), FILTER_VALIDATE_INT);
                if ($days === false) {
                    throw new \InvalidArgumentException('Invalid learning duration');
                }
                $this->session->start($days, $adminId);
                $message = __('Learning started. Enforcement remains unchanged.');
            } elseif ($action === 'finish') {
                $changed = $this->session->finish($adminId);
                $message = $changed ? __('Learning ended. Observe mode remains active.') : __('No active learning run.');
            } elseif ($action === 'apply') {
                $runId = filter_var($this->getRequest()->getParam('run_id'), FILTER_VALIDATE_INT);
                $id = $this->getRequest()->getParam('suggestion_id');
                $hash = $this->getRequest()->getParam('current_hash');
                if ($runId === false || !is_string($id) || !preg_match('/^[a-f0-9]{64}$/D', $id)
                    || !is_string($hash) || !preg_match('/^[a-f0-9]{64}$/D', $hash)) {
                    throw new \InvalidArgumentException('Invalid suggestion selection');
                }
                $changed = $this->applier->apply($runId, $id, $hash, $adminId);
                $message = $changed ? __('Selected suggestion applied. Previous rule saved for reversal.')
                    : __('Suggestion was already applied.');
            } elseif ($action === 'revert') {
                $applicationId = filter_var($this->getRequest()->getParam('application_id'), FILTER_VALIDATE_INT);
                if ($applicationId === false) {
                    throw new \InvalidArgumentException('Invalid application selection');
                }
                $changed = $this->applier->revert($applicationId, $adminId);
                $message = $changed ? __('Previous rule restored.')
                    : __('Reversal skipped. The rule changed or was already reversed.');
            } else {
                throw new \InvalidArgumentException('Invalid learning action');
            }
            $this->messageManager->addSuccessMessage($message);
        } catch (\InvalidArgumentException|\LogicException $exception) {
            $this->messageManager->addErrorMessage(__($exception->getMessage()));
        } catch (\Throwable $exception) {
            $this->logger->error('API firewall learning action failed',
                ['exception_class' => get_class($exception)]);
            $this->messageManager->addErrorMessage(__('Learning action failed. No further action was taken.'));
        }
        return $redirect;
    }
}
