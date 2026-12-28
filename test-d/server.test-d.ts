// Type-level tests, checked with `npm run test:types`. This file is never executed.
import { verifyRequestProof, verifySignedPayload } from '../server.js';

const consumeNonce = async (nonce: string, expiresAt: number) => nonce.length > 0 && expiresAt > 0;

const result = await verifyRequestProof({
  proof: 'a.b.c',
  method: 'GET',
  url: 'https://app.test/',
  expectedThumbprint: null,
  consumeNonce,
});
if (result.valid) {
  const thumbprint: string = result.thumbprint;
  // @ts-expect-error no reason on success
  const reason: string = result.reason;
} else {
  const reason: string = result.reason;
}
// @ts-expect-error expectedThumbprint and consumeNonce are required
verifyRequestProof({ proof: 'a.b.c', method: 'GET', url: 'https://app.test/' });

const signed = { payload: {}, timestamp: 1, signature: '' };
const payloadResult = await verifySignedPayload(signed, 'secret', { consumeNonce: false });
const valid: boolean = payloadResult.valid;
// @ts-expect-error replay protection must be chosen explicitly
verifySignedPayload(signed, 'secret', {});
