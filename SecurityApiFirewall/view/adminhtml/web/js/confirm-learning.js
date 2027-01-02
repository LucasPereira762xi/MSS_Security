define(['jquery', 'Magento_Ui/js/modal/confirm'], function ($, confirm) {
    'use strict';
    return function (config, element) {
        $(element).on('submit', function (event) {
            if ($(element).data('confirmed')) { return; }
            event.preventDefault();
            confirm({title: config.title, content: config.content, actions: {confirm: function () {
                $(element).data('confirmed', true);
                element.submit();
            }}});
        });
    };
});
