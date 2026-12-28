/**
 * Encoding helpers shared by the browser modules and server.js.
 * These are internal and not part of the public API.
 */

export function toBytes(data) {
    if (data === undefined || data === null) return new Uint8Array(0);
    if (typeof data === 'string') return new TextEncoder().encode(data);
    if (data instanceof ArrayBuffer) return new Uint8Array(data);
    if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    throw new TypeError('Expected a string, ArrayBuffer or typed array');
}

export function toBase64(data) {
    let binary = '';
    for (const byte of toBytes(data)) binary += String.fromCharCode(byte);
    return btoa(binary);
}

export function toBase64Url(data) {
    return toBase64(data).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text) {
    if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new TypeError('Invalid base64url');
    const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(binary, char => char.charCodeAt(0));
}

export async function sha256(data) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', toBytes(data)));
}

/** Absolute URL without the fragment, which is never sent to a server. */
export function normalizeUrl(url, base) {
    const parsed = new URL(url, base);
    parsed.hash = '';
    return parsed.href;
}

/** RFC 7638 thumbprint of a P-256 public key. */
export async function getKeyThumbprint({ x, y }) {
    return toBase64Url(await sha256(JSON.stringify({ crv: 'P-256', kty: 'EC', x, y })));
}
