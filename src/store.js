import { randomBytes } from 'node:crypto';
import { HttpError } from './http.js';

/**
 * In-memory storage, suitable for one server instance.
 * With several instances, sessions and nonces must live in shared storage such as Redis.
 */

const SESSION_LIFETIME_MS = 30 * 60 * 1000;
const MAX_SESSIONS = 1000;
const MAX_NONCES = 20000;
const MAX_CLIENTS = 10000;

function removeExpired(map, now) {
  for (const [key, { expiresAt }] of map) if (expiresAt <= now) map.delete(key);
}

export function createStore() {
  const sessions = new Map();
  const nonces = new Map();
  const clients = new Map();

  return {
    createSession(details) {
      const now = Date.now();
      if (sessions.size >= MAX_SESSIONS) removeExpired(sessions, now);
      if (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value); // Oldest
      const id = randomBytes(24).toString('base64url');
      const session = {
        ...details,
        id,
        secret: randomBytes(32).toString('base64url'),
        expiresAt: now + SESSION_LIFETIME_MS,
      };
      sessions.set(id, session);
      return session;
    },

    getSession(id) {
      const session = sessions.get(id);
      if (session && session.expiresAt > Date.now()) return session;
      sessions.delete(id);
      return null;
    },

    /** Returns a consumeNonce function that keeps each session's nonces separate. */
    nonceConsumer(scope) {
      return (nonce, expiresAt) => {
        const now = Date.now();
        const key = `${scope}:${nonce}`;
        if (nonces.get(key)?.expiresAt > now) return false;
        if (nonces.size >= MAX_NONCES) removeExpired(nonces, now);
        // Forgetting a nonce would allow a replay, so refuse instead
        if (nonces.size >= MAX_NONCES) throw new HttpError(503, 'Server is busy, try again later');
        nonces.set(key, { expiresAt });
        return true;
      };
    },

    /** Counts a request and returns false when the client is over its limit. */
    takeRequest(client, limit, windowMs = 60_000) {
      const now = Date.now();
      const entry = clients.get(client);
      if (entry && entry.expiresAt > now) return ++entry.count <= limit;
      if (clients.size >= MAX_CLIENTS) removeExpired(clients, now);
      if (clients.size >= MAX_CLIENTS) return false;
      clients.set(client, { count: 1, expiresAt: now + windowMs });
      return true;
    },
  };
}
