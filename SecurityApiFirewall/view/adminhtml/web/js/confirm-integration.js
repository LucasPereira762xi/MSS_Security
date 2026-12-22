define(['Magento_Ui/js/modal/confirm', 'uiRegistry'], function (confirm, registry) {
    'use strict';

    return function (config, button) {
        button.addEventListener('click', function (event) {
            event.preventDefault();
            confirm({
                content: config.message,
                actions: {
                    confirm: function () {
                        registry.async(config.targetName)('save', false);
                    }
                }
            });
        });
    };
});
