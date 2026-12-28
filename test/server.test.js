import assert from 'node:assert/strict';
import { createServer, request as httpRequest } from 'node:http';
import { after, before, beforeEach, describe, mock, test } from 'node:test';
import {
  createRequestSigner,
  encryptTelemetry,
  generateSessionToken,
  getNonce,
  signPayload,
} from 'client-trace';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';

const ORIGIN = 'https://demo.test';
const signer = await createRequestSigner();
let server;
let base;

async function start(options = {}) {
  const app = createApp({ allowedOrigins: [ORIGIN], publicUrl: null, trustProxy: 0, ...options });
  const instance = createServer(app);
  await new Promise((resolve) => instance.listen(0, '127.0.0.1', resolve));
  return [instance, `http://127.0.0.1:${instance.address().port}`];
}
const stop = (instance) => {
  instance.closeAllConnections();
  return new Promise((resolve) => instance.close(resolve));
};
const post = (path, body, headers = {}) =>
  fetch(base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
const postJson = async (...args) => (await post(...args)).json();
const createSession = async () => {
  const proof = await signer.sign({ method: 'POST', url: `${base}/api/session`, body: '{}' });
  const response = await post('/api/session', '{}', { 'X-Request-Proof': proof });
  assert.equal(response.status, 200);
  const session = await response.json();
  return { ...session, headers: { 'X-Session-Id': session.sessionId } };
};

before(async () => ([server, base] = await start()));
after(() => stop(server));

describe('general', () => {
  test('health, unknown paths and wrong methods', async () => {
    assert.deepEqual(await (await fetch(`${base}/api/health`)).json(), { status: 'ok' });
    assert.equal((await fetch(`${base}/nope`)).status, 404);
    assert.equal((await fetch(`${base}/constructor`)).status, 404);
    assert.equal((await fetch(`${base}/api/session`)).status, 405);
    assert.equal((await fetch(`${base}/api/health`, { method: 'HEAD' })).status, 200);
  });

  test('only allowed websites get access, without credentials', async () => {
    const allowed = await fetch(`${base}/api/health`, { headers: { Origin: ORIGIN } });
    assert.equal(allowed.headers.get('access-control-allow-origin'), ORIGIN);
    assert.equal(allowed.headers.get('timing-allow-origin'), ORIGIN);
    assert.equal(allowed.headers.get('access-control-allow-credentials'), null);

    const blocked = await fetch(`${base}/api/health`, { headers: { Origin: 'https://evil.test' } });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.headers.get('access-control-allow-origin'), null);

    const preflight = await fetch(`${base}/api/session`, { method: 'OPTIONS', headers: { Origin: ORIGIN } });
    assert.equal(preflight.status, 204);
    assert.match(preflight.headers.get('access-control-allow-headers'), /X-Request-Proof/);
  });

  for (const body of ['null', '[]', '"text"', '{broken', '']) {
    test(`body ${body || '(empty)'} is a clear 400`, async () => {
      assert.equal((await post('/api/visitor', body)).status, 400);
    });
  }

  test('large bodies are refused, with and without a declared length', async () => {
    const response = await post('/api/visitor', JSON.stringify({ verdict: 'x'.repeat(200_000) }), {
      Origin: ORIGIN,
    });
    assert.equal(response.status, 413);
    assert.equal(response.headers.get('access-control-allow-origin'), ORIGIN);

    const status = await new Promise((resolve, reject) => {
      const req = httpRequest(`${base}/api/visitor`, { method: 'POST' }, (res) => resolve(res.statusCode));
      req.on('error', reject);
      for (let i = 0; i < 3; i++) req.write('x'.repeat(50_000)); // Chunked and never finished
    });
    assert.equal(status, 413);
  });
});

describe('integrity and network', () => {
  test('hash matches the good bundle only', async () => {
    const { sha256 } = await (await fetch(`${base}/api/integrity/hash`)).json();
    const hashOf = async (path) => {
      const bytes = await (await fetch(base + path)).arrayBuffer();
      return Buffer.from(await crypto.subtle.digest('SHA-256', bytes)).toString('hex');
    };
    assert.equal(await hashOf('/api/integrity/bundle'), sha256);
    assert.notEqual(await hashOf('/api/integrity/bundle-tampered'), sha256);
  });

  test('proxy headers appear only when simulated', async () => {
    const headers = { 'X-Forwarded-For': '198.51.100.7', Via: '1.1 host' };
    const real = await fetch(`${base}/api/network/proxy`, { headers });
    assert.equal(real.headers.get('via'), null);
    assert.equal(real.headers.get('x-forwarded-for'), null);
    const simulated = await fetch(`${base}/api/network/proxy?simulate=true`, { method: 'HEAD' });
    assert.equal(simulated.headers.get('via'), '1.1 simulated-proxy');
  });
});

describe('sessions and verification', () => {
  let session;
  beforeEach(async () => (session = await createSession()));

  test('a session needs a valid proof', async () => {
    assert.equal((await post('/api/session', '{}')).status, 401);
    const proof = await signer.sign({ method: 'POST', url: `${base}/api/session`, body: '{}' });
    const headers = { 'X-Request-Proof': proof };
    assert.equal((await post('/api/session', '{}', headers)).status, 200);
    assert.equal((await post('/api/session', '{}', headers)).status, 401);
  });

  test('verification needs a session', async () => {
    for (const path of ['request', 'payload', 'token', 'decrypt']) {
      assert.equal((await post(`/api/verify/${path}`, {})).status, 401);
      assert.equal((await post(`/api/verify/${path}`, {}, { 'X-Session-Id': 'x' })).status, 401);
    }
  });

  test('signed requests: valid, changed and replayed', async () => {
    const url = `${base}/api/verify/request`;
    const body = '{"amount":10}';
    const proof = await signer.sign({ method: 'POST', url, body });
    const headers = { ...session.headers, 'X-Request-Proof': proof };
    assert.equal((await postJson('/api/verify/request', '{"amount":99}', headers)).reason, 'body-mismatch');
    assert.equal((await postJson('/api/verify/request', body, headers)).valid, true);
    assert.equal((await postJson('/api/verify/request', body, headers)).reason, 'replayed');
  });

  test('signed payloads: valid, changed and replayed', async () => {
    const signed = await signPayload({ user: { b: 1, a: 2 }, ...getNonce() }, session.secret);
    const changed = { ...signed, payload: { ...signed.payload, user: 'x' } };
    const verify = (value) => postJson('/api/verify/payload', value, session.headers);
    assert.equal((await verify(changed)).reason, 'bad-signature');
    assert.equal((await verify(signed)).valid, true);
    assert.equal((await verify(signed)).reason, 'replayed');
  });

  test('session tokens: valid, forged, other device and expired', async () => {
    const { sessionToken } = await generateSessionToken('user-1', session.hashedIp, session.secret);
    const verify = (token, agent = navigator.userAgent) =>
      postJson('/api/verify/token', { token }, { ...session.headers, 'User-Agent': agent });
    assert.deepEqual(await verify(sessionToken), { valid: true, userUniqueId: 'user-1' });
    assert.equal((await verify(sessionToken, 'Other')).reason, 'user-agent-mismatch');
    assert.equal(
      (await verify(sessionToken.replace(/.$/, (c) => (c === '0' ? '1' : '0')))).reason,
      'bad-signature',
    );
    assert.equal((await verify('nope')).reason, 'malformed');
    const other = await generateSessionToken('user-1', 'other-ip', session.secret);
    assert.equal((await verify(other.sessionToken)).reason, 'ip-mismatch');
    const old = await generateSessionToken('user-1', session.hashedIp, session.secret, 600_000);
    assert.equal((await verify(old.sessionToken)).reason, 'expired');
  });

  test('encrypted data: valid, 1 MB, changed and malformed', async () => {
    const decrypt = (value) => postJson('/api/verify/decrypt', value, session.headers);
    const data = { text: 'é'.repeat(500_000) };
    const encrypted = await encryptTelemetry(data, session.secret);
    assert.deepEqual(await decrypt(encrypted), { valid: true, data });
    const wrong = await encryptTelemetry(data.text.slice(0, 5), 'other secret');
    assert.equal((await decrypt(wrong)).reason, 'decryption-failed');
    assert.match((await decrypt({})).error, /Missing iv/);
    assert.match((await decrypt({ ...wrong, authTag: 'AAAA' })).error, /wrong format/);
  });

  test('sessions expire', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() + 31 * 60 * 1000 });
    try {
      assert.equal((await post('/api/verify/token', { token: 'x' }, session.headers)).status, 401);
    } finally {
      mock.timers.reset();
    }
  });
});

describe('visitor and reports', () => {
  const browser = { 'User-Agent': 'Mozilla/5.0 Chrome/150', 'Accept-Language': 'en' };

  test('suggests an extra check only when there are signs of automation', async () => {
    const ask = (verdict, headers) => postJson('/api/visitor', { verdict }, { ...browser, ...headers });
    assert.equal((await ask('human-like')).suggestion, 'allow');
    assert.match((await ask('human-like')).note, /not proof/);
    assert.equal((await ask('unknown')).suggestion, 'allow');
    assert.equal((await ask('ai-agent-like')).suggestion, 'extra-check');
    const agent = await ask('human-like', { 'User-Agent': 'Mozilla/5.0 (compatible; ChatGPT-User/1.0)' });
    assert.deepEqual(agent.serverSignals, ['declared-agent']);
    assert.equal(agent.suggestion, 'extra-check');
    assert.match((await ask('human')).error, /verdict must be/);
  });

  test('accepts browser report formats', async () => {
    for (const type of ['application/csp-report', 'application/reports+json']) {
      assert.equal((await post('/api/reports', '[{}]', { 'Content-Type': type })).status, 204);
    }
    assert.equal((await post('/api/reports', 'nope')).status, 400);
  });
});

describe('limits and settings', () => {
  test('rate limits count per client and ignore forged addresses', async () => {
    const [instance, address] = await start({ trustProxy: 1 });
    const send = (forwarded) =>
      fetch(`${address}/api/session`, { method: 'POST', headers: { 'X-Forwarded-For': forwarded } });
    try {
      for (let i = 0; i < 20; i++) assert.equal((await send(`10.0.0.${i}, 198.51.100.1`)).status, 401);
      const limited = await send('10.9.9.9, 198.51.100.1');
      assert.equal(limited.status, 429);
      assert.equal(limited.headers.get('retry-after'), '60');
      assert.equal((await send('198.51.100.2')).status, 401);
    } finally {
      await stop(instance);
    }
  });

  test('PUBLIC_URL is used for signed requests', async () => {
    const [instance, address] = await start({ publicUrl: 'https://api.test' });
    const send = async (url) => {
      const proof = await signer.sign({ method: 'POST', url });
      return (
        await fetch(`${address}/api/session`, { method: 'POST', headers: { 'X-Request-Proof': proof } })
      ).status;
    };
    try {
      assert.equal(await send('https://api.test/api/session'), 200);
      assert.equal(await send(`${address}/api/session`), 401);
    } finally {
      await stop(instance);
    }
  });

  test('settings are checked at start', () => {
    assert.deepEqual(loadConfig({ ALLOWED_ORIGINS: 'https://a.test/, http://localhost:3000' }), {
      port: 5000,
      allowedOrigins: ['https://a.test', 'http://localhost:3000'],
      publicUrl: null,
      trustProxy: 0,
    });
    assert.throws(() => loadConfig({ NODE_ENV: 'production' }), /PUBLIC_URL/);
    assert.throws(() => loadConfig({ ALLOWED_ORIGINS: '*' }), /ALLOWED_ORIGINS/);
    assert.throws(() => loadConfig({ TRUST_PROXY: 'yes' }), /TRUST_PROXY/);
  });
});
