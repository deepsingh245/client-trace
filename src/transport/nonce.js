/**
 * Nonce Generation
 * Generates single-use values that let a server recognize replayed requests.
 */

/**
 * Generates a new random nonce on every call.
 * Replay protection also needs the server to reject nonces it has already seen.
 * @returns {{ nonce: string }}
 */
export function getNonce() {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    const nonce = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');

    return { nonce };
}
