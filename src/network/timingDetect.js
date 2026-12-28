/**
 * Timing Anomaly Detection
 * Measures network timing to detect potential MITM slowdowns.
 */

const ENTRY_TIMEOUT_MS = 200;
const ENTRY_POLL_MS = 10;

/**
 * Finds the Resource Timing entry for a request started at or after `start`.
 * Browsers may record the entry shortly after fetch() resolves, so this waits briefly.
 * Older entries for the same URL are ignored.
 */
async function findTimingEntry(url, start) {
    // Entries are recorded under absolute URLs, so resolve relative ones first
    const name = new URL(url, document.baseURI).href;
    const deadline = performance.now() + ENTRY_TIMEOUT_MS;

    for (;;) {
        const entry = performance.getEntriesByName(name).filter(e => e.startTime >= start).pop();
        if (entry || performance.now() >= deadline) return entry;
        await new Promise(resolve => setTimeout(resolve, ENTRY_POLL_MS));
    }
}

/**
 * Measures network timing metrics for a given URL.
 * @param {string} url - The URL to measure.
 * @param {object} [thresholds] - Baseline thresholds for anomaly detection.
 * @param {number} [thresholds.dns] - Max DNS lookup time in ms.
 * @param {number} [thresholds.ttfb] - Max Time To First Byte in ms.
 * @returns {Promise<{ anomaly: boolean, metrics: object }>}
 */
export async function detectTimingAnomalies(url, thresholds = { dns: 100, ttfb: 200 }) {
    const start = performance.now();
    try {
        await fetch(url, { cache: 'no-store', method: 'HEAD' });
        const totalDuration = performance.now() - start;

        // Get detailed entries if available
        const entry = await findTimingEntry(url, start);
        let metrics = { totalDuration };
        let anomaly = false;

        if (entry) {
            const dns = entry.domainLookupEnd - entry.domainLookupStart;
            const ttfb = entry.responseStart - entry.requestStart;

            metrics = {
                ...metrics,
                dns,
                ttfb,
                tcp: entry.connectEnd - entry.connectStart
            };

            if (dns > thresholds.dns || ttfb > thresholds.ttfb) {
                anomaly = true;
            }
        } else {
            // Fallback if Resource Timing API is not available or cleared
            // Simple total duration check (rough estimate)
            if (totalDuration > (thresholds.ttfb + thresholds.dns + 50)) {
                anomaly = true;
            }
        }

        return {
            anomaly,
            metrics
        };
    } catch (error) {
        return { anomaly: false, error: error.message };
    }
}
