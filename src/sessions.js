import { createHmac, timingSafeEqual } from 'node:crypto';

const SESSION_LIFETIME_MS = 30 * 60 * 1000;

/**
 * Sessions without storage: the session ID contains the details and a signature.
 * Any server instance with the same SESSION_SECRET can check it.
 */
export function createSessions(serverSecret) {
  const hmac = (purpose, text) => createHmac('sha256', serverSecret).update(`${purpose}:${text}`).digest();

  const restore = (id, details) => ({
    ...details,
    id,
    // Never part of the ID, so a stolen ID does not reveal it
    secret: hmac('session-secret', id).toString('base64url'),
  });

  return {
    hashIp: (ip) => hmac('ip', ip).toString('hex'),

    create({ thumbprint, hashedIp }) {
      const details = { thumbprint, hashedIp, expiresAt: Date.now() + SESSION_LIFETIME_MS };
      const content = Buffer.from(JSON.stringify(details)).toString('base64url');
      return restore(`${content}.${hmac('session-id', content).toString('base64url')}`, details);
    },

    /** Returns null for a missing, changed or expired session. */
    open(id) {
      const [content, signature, ...rest] = String(id).split('.');
      if (!content || !signature || rest.length) return null;
      const expected = hmac('session-id', content).toString('base64url');
      // Compared as text, so only one spelling of an ID is valid
      if (signature.length !== expected.length) return null;
      if (!timingSafeEqual(Buffer.from(signature.padEnd(43)), Buffer.from(expected))) return null;
      const details = JSON.parse(Buffer.from(content, 'base64url').toString('utf8'));
      return details.expiresAt > Date.now() ? restore(id, details) : null;
    },
  };
}
