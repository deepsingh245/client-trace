import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequestSigner } from 'client-trace';

process.env.VERCEL = '1';
process.env.PUBLIC_URL = 'https://api.test';
process.env.ALLOWED_ORIGINS = 'https://demo.test';
process.env.TRUST_PROXY = '1';
process.env.SESSION_SECRET = 'test secret with at least 32 characters';
const { default: handler, getOriginalPath } = await import('../api/index.js');

test('the original address is restored after the rewrite', () => {
  const cases = {
    'https://x.test/api/index?vercelPath=network/proxy&simulate=true': '/api/network/proxy?simulate=true',
    'https://x.test/api/index?simulate=true&vercelPath=network%2Fproxy': '/api/network/proxy?simulate=true',
    'https://x.test/api/network/proxy?simulate=true&vercelPath=network/proxy':
      '/api/network/proxy?simulate=true',
    'https://x.test/api/health': '/api/health',
    'https://x.test/api/health?a=%20b': '/api/health?a=%20b',
  };
  for (const [address, expected] of Object.entries(cases)) assert.equal(getOriginalPath(address), expected);
});

test('the Vercel entry verifies signed requests', async () => {
  const signer = await createRequestSigner();
  const send = async (path, body, headers) => {
    const proof = await signer.sign({ method: 'POST', url: `https://api.test/api/${path}`, body });
    const request = new Request(`https://internal.test/api/index?vercelPath=${path}`, {
      method: 'POST',
      body,
      headers: { 'Content-Type': 'application/json', 'X-Request-Proof': proof, ...headers },
    });
    const response = await handler.fetch(request);
    return [response.status, await response.json()];
  };
  const [status, { sessionId }] = await send('session', '{}');
  assert.equal(status, 200);
  assert.deepEqual((await send('verify/request', '{"é": 1}', { 'X-Session-Id': sessionId }))[1].valid, true);
});
