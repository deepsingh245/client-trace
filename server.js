/**
 * Server-side verification helpers.
 * Uses Web Crypto only, so it runs in Node.js 20+, Deno, Bun and edge runtimes.
 */

import { canonicalize } from './src/utils/canonicalize.js';
import { fromBase64Url, getKeyThumbprint, normalizeUrl, sha256, toBase64Url } from './src/utils/encoding.js';

const CLOCK_SKEW_SECONDS = 30;
const MAX_PROOF_LENGTH = 16384;

const invalid = (reason) => ({ valid: false, reason });

function checkReplayOption(consumeNonce) {
    // Forgetting this would silently allow replays, so skipping it must be explicit
    if (typeof consumeNonce !== 'function' && consumeNonce !== false) {
        throw new TypeError('consumeNonce must be a function, or false to skip replay protection');
    }
}

function checkAge(seconds, maxAgeSeconds) {
    const age = Date.now() / 1000 - seconds;
    if (age > maxAgeSeconds) return 'expired';
    return age < -CLOCK_SKEW_SECONDS ? 'issued-in-future' : null;
}

async function isReplay(nonce, issuedAtSeconds, maxAgeSeconds, consumeNonce) {
    if (!consumeNonce) return false;
    const expiresAt = Math.ceil((issuedAtSeconds + maxAgeSeconds) * 1000);
    return (await consumeNonce(nonce, expiresAt)) !== true;
}

function parseProof(proof) {
    if (typeof proof !== 'string' || proof.length > MAX_PROOF_LENGTH) return null;
    const parts = proof.split('.');
    if (parts.length !== 3) return null;
    try {
        const decoder = new TextDecoder('utf-8', { fatal: true });
        const [header, claims] = parts.slice(0, 2).map(p => JSON.parse(decoder.decode(fromBase64Url(p))));
        const isValid = header?.typ === 'client-trace-proof+jwt'
            && header.alg === 'ES256'
            && header.jwk?.kty === 'EC'
            && header.jwk.crv === 'P-256'
            && typeof header.jwk.x === 'string'
            && typeof header.jwk.y === 'string'
            && Number.isFinite(claims?.iat)
            && typeof claims.jti === 'string'
            && claims.jti.length >= 16
            && claims.jti.length <= 128;
        if (!isValid) return null;
        return {
            jwk: { kty: 'EC', crv: 'P-256', x: header.jwk.x, y: header.jwk.y },
            claims,
            content: new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
            signature: fromBase64Url(parts[2])
        };
    } catch {
        return null;
    }
}

async function isSignatureValid({ jwk, content, signature }) {
    try {
        const key = await crypto.subtle.importKey(
            'jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']
        );
        return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, content);
    } catch {
        return false;
    }
}

/**
 * Verifies a proof made by createRequestSigner().sign().
 * @param {object} options
 * @param {string} options.proof - The proof sent by the browser.
 * @param {string} options.method - Method of the received request.
 * @param {string} options.url - Full public URL of the received request.
 * @param {string | ArrayBuffer | ArrayBufferView} [options.body] - Raw body, before parsing.
 * @param {string | null} options.expectedThumbprint - Thumbprint saved at sign-in. Use null only while registering a key.
 * @param {number} [options.maxAgeSeconds=60]
 * @param {function | false} options.consumeNonce - `(nonce, expiresAt) => boolean`. Must atomically store the
 *   nonce until `expiresAt` (ms) and return true only if it was new. Use false to skip replay protection.
 * @returns {Promise<{ valid: true, thumbprint: string } | { valid: false, reason: string }>}
 */
export async function verifyRequestProof({
    proof, method, url, body, expectedThumbprint, maxAgeSeconds = 60, consumeNonce
}) {
    checkReplayOption(consumeNonce);
    if (expectedThumbprint !== null && (typeof expectedThumbprint !== 'string' || !expectedThumbprint)) {
        throw new TypeError('expectedThumbprint must be a string, or null while registering a key');
    }

    const parsed = parseProof(proof);
    if (!parsed) return invalid('malformed');
    const { claims, jwk } = parsed;

    const thumbprint = await getKeyThumbprint(jwk);
    if (expectedThumbprint !== null && thumbprint !== expectedThumbprint) return invalid('wrong-key');
    if (!(await isSignatureValid(parsed))) return invalid('bad-signature');
    if (claims.htm !== method.toUpperCase()) return invalid('method-mismatch');
    if (claims.htu !== normalizeUrl(url)) return invalid('url-mismatch');
    if (claims.bh !== toBase64Url(await sha256(body))) return invalid('body-mismatch');

    const ageProblem = checkAge(claims.iat, maxAgeSeconds);
    if (ageProblem) return invalid(ageProblem);
    // Last, so that invalid proofs cannot use up nonces
    if (await isReplay(claims.jti, claims.iat, maxAgeSeconds, consumeNonce)) return invalid('replayed');

    return { valid: true, thumbprint };
}

/**
 * Verifies the output of signPayload().
 * @param {{ payload: any, timestamp: number, signature: string }} signed
 * @param {string} secret
 * @param {object} options
 * @param {number} [options.maxAgeSeconds=300]
 * @param {function | false} options.consumeNonce - As in verifyRequestProof(). Reads `payload.nonce`.
 * @returns {Promise<{ valid: true } | { valid: false, reason: string }>}
 */
export async function verifySignedPayload(signed, secret, { maxAgeSeconds = 300, consumeNonce } = {}) {
    checkReplayOption(consumeNonce);
    if (typeof secret !== 'string' || !secret) throw new TypeError('secret must be a non-empty string');

    const { payload, timestamp, signature } = signed || {};
    if (!Number.isFinite(timestamp) || !/^[0-9a-f]{64}$/.test(signature)) return invalid('malformed');

    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
    );
    const bytes = Uint8Array.from(signature.match(/../g), pair => parseInt(pair, 16));
    const content = encoder.encode(canonicalize(payload) + timestamp);
    if (!(await crypto.subtle.verify('HMAC', key, bytes, content))) return invalid('bad-signature');

    const issuedAt = timestamp / 1000;
    const ageProblem = checkAge(issuedAt, maxAgeSeconds);
    if (ageProblem) return invalid(ageProblem);
    if (consumeNonce) {
        const nonce = payload?.nonce;
        if (typeof nonce !== 'string' || !nonce) return invalid('missing-nonce');
        if (await isReplay(nonce, issuedAt, maxAgeSeconds, consumeNonce)) return invalid('replayed');
    }
    return { valid: true };
}
