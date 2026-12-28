/**
 * Script Inventory
 * Lists the scripts on a page and reports new or changed ones.
 */

import { sha256, toBase64 } from '../utils/encoding.js';

const SCRIPT_TYPES = new Set([
    '', 'module', 'importmap', 'speculationrules', 'text/javascript', 'application/javascript',
    'text/ecmascript', 'application/ecmascript'
]);

let observer = null;
let started = false;
let inventory = [];
let seenSources = new WeakMap(); // script element -> sources already recorded
let pending = new Set();
let rules = null;
let notify = null;

const resolveUrl = (src) => {
    try {
        return new URL(src, document.baseURI).href;
    } catch {
        return src;
    }
};

function parseRule(rule) {
    const { src, integrity, hash } = typeof rule === 'string' ? { src: rule } : rule;
    if (!src && !hash) throw new TypeError('Each allowed script needs a src or a hash');
    if (!src) return { hash };
    if (!src.includes('*')) return { src: resolveUrl(src), integrity };
    // Without the slash, "https://cdn.example*" would also match "https://cdn.example.evil.com"
    if (!src.endsWith('/*') || src.indexOf('*') !== src.length - 1) {
        throw new TypeError(`Wildcards are only allowed as a trailing "/*": ${src}`);
    }
    return { prefix: resolveUrl(src.slice(0, -1)), integrity };
}

function isAuthorized(script) {
    if (!rules) return null;
    return rules.some(rule => {
        if (rule.hash) return script.hash === rule.hash;
        if (!script.src || (rule.integrity && rule.integrity !== script.integrity)) return false;
        return rule.prefix ? script.src.startsWith(rule.prefix) : script.src === rule.src;
    });
}

function record(element, rawSrc, change) {
    if (!SCRIPT_TYPES.has((element.type || '').trim().toLowerCase())) return;
    const text = element.textContent;
    if (!rawSrc && !text.trim()) return; // Nothing has run yet, src may still be set

    const src = rawSrc ? resolveUrl(rawSrc) : null;
    const sources = seenSources.get(element) || new Set();
    if (sources.has(src)) return;
    const isChange = sources.size > 0;
    sources.add(src);
    seenSources.set(element, sources);

    const script = {
        src,
        inline: !src,
        hash: null,
        integrity: element.getAttribute('integrity') || null,
        firstSeen: Date.now(),
        authorized: null
    };
    inventory.push(script);

    const callback = change ? notify : null;
    const finish = () => {
        script.authorized = isAuthorized(script);
        if (callback) callback({ type: isChange ? 'changed' : 'added', script: { ...script } });
    };

    if (src) {
        finish();
        return;
    }
    const task = sha256(text)
        .then(hash => {
            script.hash = `sha256-${toBase64(hash)}`;
            finish();
        })
        .catch(error => console.error('Script inventory error:', error))
        .finally(() => pending.delete(task));
    pending.add(task);
}

function handleMutations(mutations) {
    mutations.forEach(mutation => {
        if (mutation.type === 'attributes') {
            if (mutation.target.tagName !== 'SCRIPT') return;
            // The old source may have loaded already, even if it was replaced immediately
            if (mutation.oldValue) record(mutation.target, mutation.oldValue, true);
            record(mutation.target, mutation.target.getAttribute('src'), true);
            return;
        }
        mutation.addedNodes.forEach(node => {
            if (node.nodeType !== 1) return;
            const scripts = node.tagName === 'SCRIPT' ? [node] : node.querySelectorAll('script');
            scripts.forEach(script => record(script, script.getAttribute('src'), true));
        });
    });
}

/**
 * Starts listing scripts. Calling it again restarts with the new options.
 * @param {object} [options]
 * @param {(string | { src?: string, integrity?: string, hash?: string })[]} [options.allowed] - Authorized scripts.
 *   A src may end with "/*". A hash has the CSP form "sha256-<base64>" and authorizes an inline script.
 * @param {function} [options.onChange] - Called for scripts added or changed after monitoring started.
 */
export function startScriptMonitoring({ allowed, onChange } = {}) {
    const parsedRules = allowed ? allowed.map(parseRule) : null;
    stopScriptMonitoring();
    inventory = [];
    seenSources = new WeakMap();
    pending = new Set();
    rules = parsedRules;
    notify = onChange || null;
    started = true;

    document.querySelectorAll('script').forEach(s => record(s, s.getAttribute('src'), false));

    observer = new MutationObserver(handleMutations);
    observer.observe(document, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['src'],
        attributeOldValue: true
    });
}

/**
 * Stops monitoring. The scripts found so far stay available.
 */
export function stopScriptMonitoring() {
    if (!observer) return;
    handleMutations(observer.takeRecords());
    observer.disconnect();
    observer = null;
}

/**
 * Returns every script seen since monitoring started, including removed ones.
 * @returns {Promise<{ src: string | null, inline: boolean, hash: string | null, integrity: string | null, firstSeen: number, authorized: boolean | null }[]>}
 */
export async function getScriptInventory() {
    if (observer) handleMutations(observer.takeRecords());
    await Promise.all(pending);
    return inventory.map(script => ({ ...script }));
}

/** Internal: lets collectSecurityReport() include the inventory only when monitoring was started. */
export function wasScriptMonitoringStarted() {
    return started;
}
