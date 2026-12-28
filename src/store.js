import { HttpError } from './http.js';

/**
 * In-memory list of used nonces and request counts. Each server instance has its own.
 * A real app with several instances needs shared storage, such as Redis.
 */

const MAX_NONCES = 20000;
const MAX_CLIENTS = 10000;

function removeExpired(map, now) {
  for (const [key, { expiresAt }] of map) if (expiresAt <= now) map.delete(key);
}

export function createStore() {
  const nonces = new Map();
  const clients = new Map();

  return {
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
