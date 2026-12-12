<?php
declare(strict_types=1);

namespace MSS\Security\Model\Config\Backend;

use Magento\Framework\Exception\LocalizedException;

class RetentionDays extends \Magento\Framework\App\Config\Value
{
    public function beforeSave()
    {
        $value = filter_var($this->getValue(), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 3650]]);
        if ($value === false) {
            throw new LocalizedException(__('Event retention must be an integer between 1 and 3650 days.'));
        }
        $this->setValue($value);
        return parent::beforeSave();
    }
}
