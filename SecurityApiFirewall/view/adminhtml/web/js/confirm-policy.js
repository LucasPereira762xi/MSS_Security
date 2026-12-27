define(['Magento_Ui/js/modal/confirm'], function (confirm) {
    'use strict';

    return function (config, form) {
        form.addEventListener('submit', function (event) {
            event.preventDefault();
            confirm({
                content: config.message,
                actions: {
                    confirm: function () {
                        HTMLFormElement.prototype.submit.call(form);
                    }
                }
            });
        });
    };
});
