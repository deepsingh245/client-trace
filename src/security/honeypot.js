/**
 * Honeypot Field
 * Adds a form field that people do not see but simple form-filling bots often complete.
 */

/**
 * Adds a hidden text field to a form.
 * Browser autofill can also fill it, so treat a triggered field as a hint, not as proof.
 * @param {HTMLFormElement} form - The form to protect.
 * @param {{ name?: string }} [options] - Field name. It is submitted with the form.
 * @returns {{ isTriggered: () => boolean, remove: () => void }}
 */
export function createHoneypot(form, { name = 'website_url' } = {}) {
    const wrapper = document.createElement('div');
    wrapper.setAttribute('aria-hidden', 'true');
    // Set through the DOM because a strict CSP blocks style attributes
    Object.assign(wrapper.style, {
        position: 'absolute',
        left: '-9999px',
        width: '1px',
        height: '1px',
        overflow: 'hidden'
    });

    const input = document.createElement('input');
    input.type = 'text';
    input.name = name;
    input.tabIndex = -1;
    input.setAttribute('autocomplete', 'off');

    wrapper.append(input);
    form.append(wrapper);

    return {
        isTriggered: () => input.value !== '',
        remove: () => wrapper.remove()
    };
}
