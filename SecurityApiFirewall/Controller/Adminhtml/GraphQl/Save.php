<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Controller\Adminhtml\GraphQl;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Data\Form\FormKey\Validator;
use MSS\SecurityApiFirewall\Model\GraphQl\Catalog;
use MSS\SecurityApiFirewall\Model\GraphQl\PolicyRepository;

class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MSS_SecurityApiFirewall::graphql_manage';

    public function __construct(Action\Context $context, private Validator $formKeyValidator,
        private Catalog $catalog, private PolicyRepository $repository)
    {
        parent::__construct($context);
    }

    public function execute()
    {
        $redirect = $this->resultRedirectFactory->create();
        $redirect->setPath('mss_api_firewall/graphql/index');
        if (!$this->formKeyValidator->validate($this->getRequest())) {
            $this->messageManager->addErrorMessage(__('Invalid form key. No policy was changed.'));
            return $redirect;
        }
        try {
            $field = $this->getRequest()->getParam('field');
            $input = $this->getRequest()->getPostValue();
            if (!is_string($field) || !is_array($input) || !$this->catalog->contains($field)) {
                throw new \InvalidArgumentException('Unknown GraphQL root field');
            }
            $this->repository->save($field, $input);
            $this->messageManager->addSuccessMessage(__('GraphQL field policy saved.'));
        } catch (\InvalidArgumentException $exception) {
            $this->messageManager->addErrorMessage(__($exception->getMessage()));
        } catch (\Throwable $exception) {
            $this->messageManager->addErrorMessage(__('GraphQL policy could not be saved.'));
        }
        return $redirect;
    }
}
