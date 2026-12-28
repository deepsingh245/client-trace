import { encryptTelemetry, generateSessionToken, getNonce, signPayload } from 'client-trace';
import { BACKEND_URL, describeVerdict, withSession } from '../api.js';

const PATH = '/api/verify/request';
const ORDER = JSON.stringify({ item: 'book', amount: 10 });
const CHANGED_ORDER = JSON.stringify({ item: 'book', amount: 9999 });

const sendOrder = ({ sentBody = ORDER, times = 1 } = {}) =>
  withSession(async ({ signer, post }) => {
    const proof = await signer.sign({ method: 'POST', url: BACKEND_URL + PATH, body: ORDER });
    const answers = [];
    for (let i = 0; i < times; i++) answers.push(await post(PATH, sentBody, { 'X-Request-Proof': proof }));
    const last = answers.at(-1);
    return {
      ...describeVerdict(last, 'The server accepted the request.'),
      rows: [
        ['Signed', ORDER],
        ['Sent', times > 1 ? `The same request, ${times} times` : sentBody],
        ['Your key', signer.keyThumbprint],
      ],
      raw: { proof, answers },
    };
  });

const requests = {
  id: 'requests',
  title: 'Signed requests',
  text: 'Signs each request with a private key that page code cannot read. A stolen session ID alone is then useless, and a request cannot be changed or sent twice.',
  needsBackend: true,
  code: `
// Browser
const signer = await createRequestSigner();
const proof = await signer.sign({ method: 'POST', url, body });
await fetch(url, { method: 'POST', body, headers: { 'X-Request-Proof': proof } });

// Server
import { verifyRequestProof } from 'client-trace/server.js';
const { valid, reason } = await verifyRequestProof({
  proof, method, url, body,
  expectedThumbprint: session.thumbprint,
  consumeNonce,
});`,
  actions: [
    { label: 'Send a signed request', run: () => sendOrder() },
    { label: 'Change the body', simulated: true, run: () => sendOrder({ sentBody: CHANGED_ORDER }) },
    { label: 'Send it twice', simulated: true, run: () => sendOrder({ times: 2 }) },
  ],
};

const sendPayload = (change) =>
  withSession(async ({ secret, post }) => {
    const signed = await signPayload({ event: 'login', plan: 'free', ...getNonce() }, secret);
    const sent = change ? { ...signed, payload: { ...signed.payload, plan: 'pro' } } : signed;
    const answer = await post('/api/verify/payload', sent);
    return {
      ...describeVerdict(answer, 'The server accepted the data.'),
      rows: [
        ['Signed plan', signed.payload.plan],
        ['Sent plan', sent.payload.plan],
      ],
      raw: { sent, answer },
    };
  });

const payloads = {
  id: 'payloads',
  title: 'Signed data',
  text: 'Signs data with a secret that the server gave to this session. Simpler than a signed request, but any script on the page can read the secret.',
  needsBackend: true,
  code: `
const signed = await signPayload({ event: 'login', ...getNonce() }, sessionSecret);

// Server
await verifySignedPayload(signed, sessionSecret, { consumeNonce });`,
  actions: [
    { label: 'Send signed data', run: () => sendPayload(false) },
    { label: 'Change the data', simulated: true, run: () => sendPayload(true) },
  ],
};

const sendToken = (hashedIp) =>
  withSession(async (session) => {
    const raw = await generateSessionToken('user-123', hashedIp || session.hashedIp, session.secret);
    const answer = await session.post('/api/verify/token', { token: raw.sessionToken });
    return {
      ...describeVerdict(answer, 'The server accepted the token.'),
      rows: [
        ['User', raw.components.userUniqueId],
        ['Valid for', '5 to 10 minutes'],
      ],
      raw: { ...raw, answer },
    };
  });

const tokens = {
  id: 'tokens',
  title: 'Session token',
  text: 'Creates a short-lived token tied to one user, browser and network address. The server gives the browser a hash of its address, never the address itself.',
  needsBackend: true,
  code: `
const { sessionToken } = await generateSessionToken(userId, hashedIp, sessionSecret);`,
  actions: [
    { label: 'Create and check a token', run: () => sendToken() },
    { label: 'Use another network', simulated: true, run: () => sendToken('0'.repeat(64)) },
  ],
};

const sendEncrypted = (damage) =>
  withSession(async ({ secret, post }) => {
    const encrypted = await encryptTelemetry({ page: 'checkout', errors: 0 }, secret);
    const { ciphertext } = encrypted;
    const sent = damage
      ? { ...encrypted, ciphertext: (ciphertext[0] === 'A' ? 'B' : 'A') + ciphertext.slice(1) }
      : encrypted;
    const answer = await post('/api/verify/decrypt', sent);
    return {
      ...describeVerdict(answer, 'The server decrypted the data.'),
      rows: [
        ['Sent', sent.ciphertext],
        ['Server read', answer.valid ? JSON.stringify(answer.data) : 'Nothing'],
      ],
      raw: { sent, answer },
    };
  });

const encryption = {
  id: 'encryption',
  title: 'Encrypted data',
  text: 'Encrypts data with AES-256-GCM, so logs and proxies between the browser and your server only see scrambled text. Use it on top of HTTPS, not instead of it.',
  needsBackend: true,
  code: `
const encrypted = await encryptTelemetry({ page: 'checkout' }, sessionSecret);`,
  actions: [
    { label: 'Encrypt and send', run: () => sendEncrypted(false) },
    { label: 'Damage it on the way', simulated: true, run: () => sendEncrypted(true) },
  ],
};

export const signingDemos = [requests, payloads, tokens, encryption];
