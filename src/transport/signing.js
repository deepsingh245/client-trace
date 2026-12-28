/**
 * Request Payload Signing
 * Signs outgoing telemetry using HMAC-SHA256 to ensure authenticity and integrity.
 */

/**
 * Signs a payload object.
 * @param {object} payload - The data to sign.
 * @param {string} secret - The shared secret key.
 * @returns {Promise<{ payload: object, timestamp: number, signature: string }>}
 */
export async function signPayload(payload, secret) {
    const timestamp = Date.now();

    // Canonical JSON: sort object keys at every level so key order does not affect the signature
    const canonicalize = (value) => JSON.stringify(value, (_, v) => {
        if (typeof v !== 'object' || v === null || Array.isArray(v)) return v;
        return Object.fromEntries(Object.keys(v).sort().map(key => [key, v[key]]));
    });

    const dataString = canonicalize(payload) + timestamp;
    const encoder = new TextEncoder();
    const keyData = encoder.encode(secret);
    const messageData = encoder.encode(dataString);

    const key = await crypto.subtle.importKey(
        'raw',
        keyData,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    );

    const signature = await crypto.subtle.sign('HMAC', key, messageData);
    const signatureArray = Array.from(new Uint8Array(signature));
    const signatureHex = signatureArray.map(b => b.toString(16).padStart(2, '0')).join('');

    return {
        payload,
        timestamp,
        signature: signatureHex
    };
}
