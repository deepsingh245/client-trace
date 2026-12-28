/**
 * Canonical JSON: sorts object keys at every level so key order does not affect a signature.
 */
export function canonicalize(value) {
    return JSON.stringify(value, (_, v) => {
        if (typeof v !== 'object' || v === null || Array.isArray(v)) return v;
        return Object.fromEntries(Object.keys(v).sort().map(key => [key, v[key]]));
    });
}
