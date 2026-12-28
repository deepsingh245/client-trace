/**
 * Request Signing Without a Shared Secret
 * Signs requests with a private key that page code can use but cannot read.
 */

import { getKeyThumbprint, normalizeUrl, sha256, toBase64Url } from '../utils/encoding.js';

const DB_NAME = 'client-trace';
const STORE_NAME = 'keys';
const KEY_ID = 'request-signer';
const ALGORITHM = { name: 'ECDSA', namedCurve: 'P-256' };

let memoryKeys = null;

const toPromise = (request) => new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
});

async function loadOrStoreKeys(newKeys) {
    const open = indexedDB.open(DB_NAME, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE_NAME);
    const db = await toPromise(open);
    try {
        const transaction = db.transaction(STORE_NAME, 'readwrite');
        const done = new Promise((resolve, reject) => {
            transaction.oncomplete = resolve;
            transaction.onabort = () => reject(transaction.error);
        });
        done.catch(() => {}); // Reported through the await below, or replaced by an earlier error
        // One transaction for both steps, so two tabs cannot end up with different keys
        const store = transaction.objectStore(STORE_NAME);
        const existing = await toPromise(store.get(KEY_ID));
        if (!existing) await toPromise(store.put(newKeys, KEY_ID));
        await done;
        return existing || newKeys;
    } finally {
        db.close();
    }
}

async function getKeys() {
    if (memoryKeys) return { keys: memoryKeys, persisted: false };
    const newKeys = await crypto.subtle.generateKey(ALGORITHM, false, ['sign', 'verify']);
    try {
        return { keys: await loadOrStoreKeys(newKeys), persisted: true };
    } catch {
        // Storage can be unavailable, for example in private windows
        memoryKeys = memoryKeys || newKeys;
        return { keys: memoryKeys, persisted: false };
    }
}

/**
 * Creates a request signer, reusing this browser's key if it has one.
 * Save `keyThumbprint` on your server when the user signs in. A proof means little without it.
 * @returns {Promise<{ keyThumbprint: string, publicKey: object, persisted: boolean, sign: function }>}
 */
export async function createRequestSigner() {
    const { keys, persisted } = await getKeys();
    const { x, y } = await crypto.subtle.exportKey('jwk', keys.publicKey);
    const publicKey = { crv: 'P-256', kty: 'EC', x, y };

    return {
        keyThumbprint: await getKeyThumbprint(publicKey),
        publicKey,
        persisted,

        /**
         * Signs one request. Use each proof once.
         * @param {{ method: string, url: string, body?: string | ArrayBuffer | ArrayBufferView }} request
         * @returns {Promise<string>} - Proof to send with the request, for example in a header.
         */
        async sign({ method, url, body }) {
            const header = { typ: 'client-trace-proof+jwt', alg: 'ES256', jwk: publicKey };
            const claims = {
                htm: method.toUpperCase(),
                htu: normalizeUrl(url, globalThis.document?.baseURI),
                iat: Math.floor(Date.now() / 1000),
                jti: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
                bh: toBase64Url(await sha256(body))
            };
            const content = [header, claims].map(part => toBase64Url(JSON.stringify(part))).join('.');
            const signature = await crypto.subtle.sign(
                { name: 'ECDSA', hash: 'SHA-256' },
                keys.privateKey,
                new TextEncoder().encode(content)
            );
            return `${content}.${toBase64Url(signature)}`;
        }
    };
}
