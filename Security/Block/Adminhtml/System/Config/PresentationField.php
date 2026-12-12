<?php

declare(strict_types=1);

namespace MSS\Security\Block\Adminhtml\System\Config;

use Magento\Config\Block\System\Config\Form\Field;
use Magento\Framework\Data\Form\Element\AbstractElement;

abstract class PresentationField extends Field
{
    private static bool $stylesheetIncluded = false;

    public function render(AbstractElement $element)
    {
        $stylesheet = '';
        if (!self::$stylesheetIncluded) {
            $stylesheet = '<link rel="stylesheet" href="'
                . $this->escapeUrl($this->getViewFileUrl('MSS_Security::css/mss.css')) . '" />';
            self::$stylesheetIncluded = true;
        }
        return '<tr id="row_' . $this->escapeHtmlAttr($element->getHtmlId()) . '"><td colspan="3">'
            . $stylesheet . $this->_toHtml() . '</td></tr>';
    }
}
