define([], function () {
    'use strict';

    return function (config, button) {
        button.addEventListener('click', function () {
            var configForm = button.closest('form');
            var formKey = configForm && configForm.querySelector('input[name="form_key"]');
            var action = button.getAttribute('data-mss-action');
            if (!formKey || !formKey.value || !action) {
                return;
            }

            var form = document.createElement('form');
            form.method = 'post';
            form.action = action;
            var field = document.createElement('input');
            field.type = 'hidden';
            field.name = 'form_key';
            field.value = formKey.value;
            form.appendChild(field);
            document.body.appendChild(form);
            button.disabled = true;
            form.submit();
        });
    };
});
