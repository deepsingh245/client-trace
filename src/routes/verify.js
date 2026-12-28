import { createDecipheriv, createHmac, pbkdf2, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { verifyRequestProof, verifySignedPayload } from 'client-trace/server.js';
import { HttpError, parseJsonObject } from '../http.js';

const deriveKey = promisify(pbkdf2);
const TOKEN_BUCKET_MS = 300_000; // Default of generateSessionToken()
const invalid = (reason) => ({ valid: false, reason });

export function verifySessionToken(token, { secret, hashedIp }, userAgent) {
  const match = /^v1\.([A-Za-z0-9+/]+={0,2})\.([0-9a-f]{64})$/.exec(token);
  if (!match) return invalid('malformed');

  const content = Buffer.from(match[1], 'base64');
  const expected = createHmac('sha256', secret).update(content).digest();
  if (!timingSafeEqual(expected, Buffer.from(match[2], 'hex'))) return invalid('bad-signature');

  const components = JSON.parse(content.toString('latin1'));
  const age = Math.floor(Date.now() / TOKEN_BUCKET_MS) - components.timeBucket;
  // The previous bucket is accepted too, for tokens made just before it ended
  if (age !== 0 && age !== 1) return invalid('expired');
  if (components.hashedIp !== hashedIp) return invalid('ip-mismatch');
  if (components.userAgent !== userAgent) return invalid('user-agent-mismatch');
  return { valid: true, userUniqueId: components.userUniqueId };
}

export async function decryptTelemetry(encrypted, secret) {
  const [iv, ciphertext, authTag, salt] = ['iv', 'ciphertext', 'authTag', 'salt'].map((name) => {
    if (typeof encrypted?.[name] !== 'string') throw new HttpError(400, `Missing ${name}`);
    return Buffer.from(encrypted[name], 'base64');
  });
  if (iv.length !== 12 || authTag.length !== 16 || salt.length !== 16) {
    throw new HttpError(400, 'Encrypted data has the wrong format');
  }
  const key = await deriveKey(secret, salt, 100_000, 32, 'sha256');
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    decipher.setAuthTag(authTag);
    const text = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    return { valid: true, data: JSON.parse(text) };
  } catch {
    return invalid('decryption-failed');
  }
}

export const verifyRoutes = {
  'POST /api/verify/request': {
    session: true,
    handler: ({ method, headers, body, store, session, publicUrl }) =>
      verifyRequestProof({
        proof: headers.get('x-request-proof'),
        method,
        url: publicUrl,
        body,
        expectedThumbprint: session.thumbprint,
        consumeNonce: store.nonceConsumer(`request:${session.id}`),
      }),
  },

  'POST /api/verify/payload': {
    session: true,
    handler: ({ body, store, session }) =>
      verifySignedPayload(parseJsonObject(body), session.secret, {
        consumeNonce: store.nonceConsumer(`payload:${session.id}`),
      }),
  },

  'POST /api/verify/token': {
    session: true,
    handler: ({ headers, body, session }) =>
      verifySessionToken(String(parseJsonObject(body).token), session, headers.get('user-agent')),
  },

  'POST /api/verify/decrypt': {
    session: true,
    limit: 30, // Deriving the key is slow on purpose
    maxBytes: 2 * 1024 * 1024,
    handler: ({ body, session }) => decryptTelemetry(parseJsonObject(body), session.secret),
  },
};
