import { getNonce } from '../index.js';

describe('getNonce', () => {
  test('returns 16 random bytes as hex, different on every call', () => {
    const nonces = Array.from({ length: 100 }, () => getNonce().nonce);
    nonces.forEach((nonce) => expect(nonce).toMatch(/^[0-9a-f]{32}$/));
    expect(new Set(nonces).size).toBe(100);
  });
});
