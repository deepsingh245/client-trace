import { jest } from '@jest/globals';
import { createRequestSigner, getNonce, signPayload } from '../index.js';
import { verifyRequestProof, verifySignedPayload } from '../server.js';

const URL_ = 'https://app.test/api?x=1';
const createStore = () => {
  const seen = new Set();
  return (nonce) => !seen.has(nonce) && Boolean(seen.add(nonce));
};
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

afterEach(() => jest.restoreAllMocks());

describe('request proofs', () => {
  let signer;
  let request;
  let proof;
  const verify = (changes) => verifyRequestProof({ ...request, proof, ...changes });

  beforeEach(async () => {
    signer = await createRequestSigner();
    request = {
      method: 'POST',
      url: URL_,
      body: '{"a":"é"}',
      expectedThumbprint: signer.keyThumbprint,
      consumeNonce: createStore(),
    };
    proof = await signer.sign(request);
  });

  test('accepts a matching request once', async () => {
    expect(await verify()).toEqual({ valid: true, thumbprint: signer.keyThumbprint });
    expect(await verify()).toEqual({ valid: false, reason: 'replayed' });
  });

  test('accepts equivalent methods, bodies and fragments', async () => {
    const body = Buffer.from(request.body);
    const result = await verify({ method: 'post', url: `${URL_}#top`, body });
    expect(result.valid).toBe(true);
  });

  test.each([
    ['method-mismatch', { method: 'PUT' }],
    ['url-mismatch', { url: 'https://app.test/api?x=2' }],
    ['url-mismatch', { url: 'https://evil.test/api?x=1' }],
    ['body-mismatch', { body: '{}' }],
    ['body-mismatch', { body: undefined }],
    ['wrong-key', { expectedThumbprint: 'someone-else' }],
    ['malformed', { proof: 'nope' }],
    ['malformed', { proof: undefined }],
    ['malformed', { proof: 'a.b.c' }],
  ])('rejects %s', async (reason, changes) => {
    expect(await verify(changes)).toEqual({ valid: false, reason });
  });

  test('rejects changed claims and does not use up the nonce', async () => {
    const [header, claims, signature] = proof.split('.');
    const changed = { ...JSON.parse(Buffer.from(claims, 'base64url')), htm: 'DELETE' };
    const forged = `${header}.${encode(changed)}.${signature}`;
    expect((await verify({ proof: forged, method: 'DELETE' })).reason).toBe('bad-signature');
    expect((await verify()).valid).toBe(true);
  });

  test('rejects other algorithms', async () => {
    const [header, claims] = proof.split('.');
    const none = { ...JSON.parse(Buffer.from(header, 'base64url')), alg: 'none' };
    expect((await verify({ proof: `${encode(none)}.${claims}.` })).reason).toBe('malformed');
  });

  test('rejects old and future proofs', async () => {
    const now = Date.now();
    const clock = jest.spyOn(Date, 'now').mockReturnValue(now + 62_000);
    expect((await verify()).reason).toBe('expired');
    clock.mockReturnValue(now - 40_000);
    expect((await verify()).reason).toBe('issued-in-future');
  });

  test('security options cannot be forgotten', async () => {
    await expect(verify({ consumeNonce: undefined })).rejects.toThrow(TypeError);
    await expect(verify({ expectedThumbprint: undefined })).rejects.toThrow(TypeError);
    expect((await verify({ expectedThumbprint: null, consumeNonce: false })).valid).toBe(true);
  });

  test('a failing nonce store rejects instead of accepting', async () => {
    const consumeNonce = () => Promise.reject(new Error('store down'));
    await expect(verify({ consumeNonce })).rejects.toThrow('store down');
    expect((await verify({ consumeNonce: () => undefined })).reason).toBe('replayed');
  });
});

describe('verifySignedPayload', () => {
  test('accepts signPayload output once, after a JSON round trip', async () => {
    const payload = { z: { b: 1, a: [{ d: 'é' }] }, ...getNonce() };
    const signed = JSON.parse(JSON.stringify(await signPayload(payload, 'secret')));
    const options = { consumeNonce: createStore() };
    expect(await verifySignedPayload(signed, 'secret', options)).toEqual({ valid: true });
    expect((await verifySignedPayload(signed, 'secret', options)).reason).toBe('replayed');
  });

  test('rejects changed, old, malformed and nonce-less payloads', async () => {
    const signed = await signPayload({ a: 1 }, 'secret');
    const verify = (value, secret = 'secret', consumeNonce = false) =>
      verifySignedPayload(value, secret, { consumeNonce }).then((r) => r.reason);
    expect(await verify(signed)).toBeUndefined();
    expect(await verify({ ...signed, payload: { a: 2 } })).toBe('bad-signature');
    expect(await verify({ ...signed, timestamp: signed.timestamp + 1 })).toBe('bad-signature');
    expect(await verify(signed, 'other')).toBe('bad-signature');
    expect(await verify(signed, 'secret', createStore())).toBe('missing-nonce');
    expect(await verify({ ...signed, signature: 'zz' })).toBe('malformed');
    expect(await verify(null)).toBe('malformed');
    jest.spyOn(Date, 'now').mockReturnValue(signed.timestamp + 301_000);
    expect(await verify(signed)).toBe('expired');
    await expect(verifySignedPayload(signed, 'secret')).rejects.toThrow(TypeError);
  });
});
