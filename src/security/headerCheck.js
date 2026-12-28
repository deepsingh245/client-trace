/**
 * Security Header Check
 * Detects missing or changed HTTP security headers, as received by this browser.
 */

/**
 * Fetches a same-origin page and compares its headers with the expected values.
 * @param {string} url - Same-origin page to check.
 * @param {Object<string, string | RegExp | true>} expected - Expected values by header name. `true` accepts any value.
 * @returns {Promise<{ ok: boolean, missing: string[], changed: { name: string, actual: string }[], error?: string }>}
 */
export async function checkSecurityHeaders(url, expected) {
    try {
        const target = new URL(url, document.baseURI);
        if (target.origin !== window.location.origin) {
            throw new Error('Only same-origin pages can be checked');
        }

        const response = await fetch(target.href, { cache: 'no-store' });
        if (!response.ok) throw new Error(`Request failed with status ${response.status}`);

        const missing = [];
        const changed = [];
        Object.entries(expected).forEach(([name, rule]) => {
            const actual = response.headers.get(name);
            if (actual === null) {
                missing.push(name);
                return;
            }
            const matches = rule === true
                || (rule instanceof RegExp ? actual.search(rule) !== -1 : actual === rule);
            if (!matches) changed.push({ name, actual });
        });

        return { ok: missing.length === 0 && changed.length === 0, missing, changed };
    } catch (error) {
        console.error('Security header check failed:', error);
        return { ok: false, missing: [], changed: [], error: error.message };
    }
}
