import { createHmac, randomBytes } from 'node:crypto';
import { applyCors, getClientIp, HttpError, readBody, sendJson } from './http.js';
import { createStore } from './store.js';
import { integrityRoutes } from './routes/integrity.js';
import { networkRoutes } from './routes/network.js';
import { sessionRoutes } from './routes/session.js';
import { verifyRoutes } from './routes/verify.js';
import { visitorRoutes } from './routes/visitor.js';

const DEFAULT_MAX_BYTES = 100 * 1024;
const REQUESTS_PER_MINUTE = 300;

/**
 * Each route is `'METHOD /path': { handler, session?, limit?, maxBytes? }`.
 * A handler returns the JSON response, or sends the response itself and returns nothing.
 */
const routes = {
  ...networkRoutes,
  ...integrityRoutes,
  ...sessionRoutes,
  ...verifyRoutes,
  ...visitorRoutes,
};
const paths = new Set(Object.keys(routes).map((key) => key.split(' ')[1]));

export function createApp({ allowedOrigins, publicUrl, trustProxy }) {
  const store = createStore();
  const ipSalt = randomBytes(32); // New on every start, so hashes cannot be linked over time

  async function handle(req, res) {
    const isAllowed = applyCors(req, res, allowedOrigins);
    if (!isAllowed) throw new HttpError(403, 'This website is not allowed to use the server');
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (!req.url.startsWith('/')) throw new HttpError(400, 'Invalid address');
    const url = new URL(`http://localhost${req.url}`);
    const method = req.method === 'HEAD' ? 'GET' : req.method;
    const name = `${method} ${url.pathname}`;
    const route = Object.hasOwn(routes, name) ? routes[name] : null;
    if (!route) {
      throw paths.has(url.pathname)
        ? new HttpError(405, 'Method not allowed')
        : new HttpError(404, 'Not found');
    }

    const ip = getClientIp(req, trustProxy);
    const isWithinLimit =
      store.takeRequest(ip, REQUESTS_PER_MINUTE) &&
      (!route.limit || store.takeRequest(`${ip} ${name}`, route.limit));
    if (!isWithinLimit) {
      res.setHeader('Retry-After', '60');
      throw new HttpError(429, 'Too many requests, try again in a minute');
    }

    let session = null;
    if (route.session) {
      session = store.getSession(req.headers['x-session-id']);
      if (!session) throw new HttpError(401, 'Session is missing or expired');
    }

    const result = await route.handler({
      req,
      res,
      url,
      store,
      session,
      body: method === 'GET' ? null : await readBody(req, route.maxBytes || DEFAULT_MAX_BYTES),
      publicUrl: `${publicUrl || `http://${req.headers.host}`}${req.url}`,
      hashedIp: createHmac('sha256', ipSalt).update(ip).digest('hex'),
    });
    if (result !== undefined) sendJson(res, 200, result);
  }

  return async (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    try {
      await handle(req, res);
    } catch (error) {
      const status = error instanceof HttpError ? error.status : 500;
      if (status === 500) console.error('Unexpected error:', error);
      if (res.headersSent) {
        res.end();
        return;
      }
      if (!req.complete) {
        // The rest of the body is not wanted
        res.setHeader('Connection', 'close');
        res.once('finish', () => setTimeout(() => req.destroy(), 100));
      }
      sendJson(res, status, { error: status === 500 ? 'Internal server error' : error.message });
    }
  };
}
