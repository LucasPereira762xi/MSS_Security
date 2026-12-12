const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

test('manual validation submits only the form key to its own action', () => {
    let initialize;
    const source = fs.readFileSync(path.join(__dirname, '../../view/adminhtml/web/js/license-validation.js'), 'utf8');
    const submitted = { count: 0, fields: [] };
    const document = {
        body: { appendChild(form) { submitted.form = form; } },
        createElement(tag) {
            if (tag === 'form') {
                return { appendChild(field) { submitted.fields.push(field); }, submit() { submitted.count++; } };
            }
            return {};
        }
    };
    vm.runInNewContext(source, { document, define(_deps, factory) { initialize = factory(); } });
    let onClick;
    const button = {
        disabled: false,
        getAttribute(name) { return name === 'data-mss-action' ? '/admin/mss_security/license/validate/' : null; },
        closest() { return { querySelector() { return { value: 'native-form-key' }; } }; },
        addEventListener(_name, handler) { onClick = handler; }
    };
    initialize({}, button);
    onClick();
    assert.equal(submitted.count, 1);
    assert.equal(submitted.form.method, 'post');
    assert.equal(submitted.form.action, '/admin/mss_security/license/validate/');
    assert.equal(submitted.fields.length, 1);
    assert.equal(submitted.fields[0].name, 'form_key');
    assert.equal(submitted.fields[0].value, 'native-form-key');
    assert.equal(button.disabled, true);
});
