/**
 * Policy Violation Reports
 * Reports CSP, Trusted Types and Integrity-Policy violations in one format.
 */

/**
 * Calls a function for each policy violation on the page.
 * The policies themselves must be set by the server through HTTP headers.
 * @param {function} callback - Receives each violation.
 * @returns {() => void} - Stops listening.
 */
export function listenForPolicyReports(callback) {
    const handleViolation = (e) => {
        callback({
            type: /trusted-types/.test(e.effectiveDirective) ? 'trusted-types' : 'csp',
            directive: e.effectiveDirective,
            blockedURL: e.blockedURI,
            reportOnly: e.disposition === 'report',
            sourceFile: e.sourceFile || null,
            lineNumber: e.lineNumber,
            sample: e.sample
        });
    };
    document.addEventListener('securitypolicyviolation', handleViolation);

    let observer = null;
    if (typeof ReportingObserver !== 'undefined') {
        observer = new ReportingObserver(reports => {
            reports.forEach(({ body }) => callback({
                type: 'integrity-policy',
                directive: body.destination,
                blockedURL: body.blockedURL,
                reportOnly: Boolean(body.reportOnly),
                sourceFile: null,
                lineNumber: 0,
                sample: ''
            }));
        }, { types: ['integrity-violation'], buffered: true });
        observer.observe();
    }

    return () => {
        document.removeEventListener('securitypolicyviolation', handleViolation);
        if (observer) observer.disconnect();
    };
}
