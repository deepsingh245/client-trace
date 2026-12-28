/**
 * Script Injection / Extension Detection
 * Detects unauthorized script injections and suspicious globals.
 */

let observer = null;
let injectedScripts = [];
const detectionCallbacks = new Set();
const knownScripts = new Set();

/**
 * Starts monitoring for script injections and checks for suspicious globals.
 * @param {string[]} [allowedGlobals] - List of allowed global variables.
 * @param {function} [onDetection] - Callback fired when injection is suspected. Active until stopInjectionMonitoring().
 * @returns {{ extensionSuspected: boolean, injectedScripts: string[], suspiciousGlobals: string[] }}
 */
export function detectInjections(allowedGlobals = [], onDetection) {
    const suspiciousGlobals = [];

    // 1. Check for suspicious globals
    const commonExtensionGlobals = [
        'chrome', 'browser', 'safari', 'firefox', '__REACT_DEVTOOLS_GLOBAL_HOOK__'
    ];

    // Combine defaults with user allowed list to filter
    // Actually we want to find things that ARE in commonExtensionGlobals but NOT allowed?
    // Or just report anything in commonExtensionGlobals?
    // Usually extensions inject 'chrome' etc.

    commonExtensionGlobals.forEach(g => {
        if (window[g] && !allowedGlobals.includes(g)) {
            suspiciousGlobals.push(g);
        }
    });

    if (onDetection) detectionCallbacks.add(onDetection);

    // 2. Start MutationObserver
    if (!observer) {
        // Only trust scripts present when monitoring starts. Doing this on later calls
        // would hide scripts the observer has not reported yet.
        document.querySelectorAll('script').forEach(s => {
            if (s.src) knownScripts.add(s.src);
        });

        observer = new MutationObserver((mutations) => {
            mutations.forEach(mutation => {
                mutation.addedNodes.forEach(node => {
                    if (node.tagName === 'SCRIPT') {
                        const src = node.src || 'inline';
                        if (!knownScripts.has(src)) {
                            injectedScripts.push(src);
                            detectionCallbacks.forEach(callback => {
                                callback({
                                    type: 'script_injection',
                                    src: src
                                });
                            });
                        }
                    }
                });
            });
        });

        observer.observe(document.documentElement, {
            childList: true,
            subtree: true
        });
    }

    return {
        extensionSuspected: suspiciousGlobals.length > 0,
        injectedScripts, // Note: usually empty on first call, the observer keeps adding to it
        suspiciousGlobals
    };
}

/**
 * Stops monitoring and clears the recorded scripts and callbacks.
 */
export function stopInjectionMonitoring() {
    if (observer) {
        observer.disconnect();
        observer = null;
    }
    injectedScripts = [];
    detectionCallbacks.clear();
}
