import { applyCors, getClientIp, HttpError, readBody } from './http.js';
import { createSessions } from './sessions.js';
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
 * A handler returns the data to send as JSON, or a Response.
 */
const routes = {
  ...networkRoutes,
  ...integrityRoutes,
  ...sessionRoutes,
  ...verifyRoutes,
  ...visitorRoutes,
};
const paths = new Set(Object.keys(routes).map((key) => key.split(' ')[1]));

/**
 * Creates the app as a function from a web-standard Request to a Response.
 * `path` is the address the visitor used, with its query. `ip` is the direct connection's address.
 */
export function createApp({ allowedOrigins, publicUrl, trustProxy, sessionSecret }) {
  const store = createStore();
  const sessions = createSessions(sessionSecret);

  async function handle(request, { path, ip: directIp }, responseHeaders) {
    const { headers } = request;
    const isAllowed = applyCors(headers, responseHeaders, allowedOrigins);
    if (!isAllowed) throw new HttpError(403, 'This website is not allowed to use the server');
    if (request.method === 'OPTIONS') return new Response(null, { status: 204 });

    if (!path.startsWith('/')) throw new HttpError(400, 'Invalid address');
    const url = new URL(`http://localhost${path}`);
    const method = request.method === 'HEAD' ? 'GET' : request.method;
    const name = `${method} ${url.pathname}`;
    const route = Object.hasOwn(routes, name) ? routes[name] : null;
    if (!route) {
      throw paths.has(url.pathname)
        ? new HttpError(405, 'Method not allowed')
        : new HttpError(404, 'Not found');
    }

    const ip = getClientIp(headers, directIp, trustProxy);
    const isWithinLimit =
      store.takeRequest(ip, REQUESTS_PER_MINUTE) &&
      (!route.limit || store.takeRequest(`${ip} ${name}`, route.limit));
    if (!isWithinLimit) {
      responseHeaders.set('Retry-After', '60');
      throw new HttpError(429, 'Too many requests, try again in a minute');
    }

    let session = null;
    if (route.session) {
      session = sessions.open(headers.get('x-session-id'));
      if (!session) throw new HttpError(401, 'Session is missing or expired');
    }

    const result = await route.handler({
      method,
      headers,
      responseHeaders,
      url,
      store,
      sessions,
      session,
      body: method === 'GET' ? null : await readBody(request, route.maxBytes || DEFAULT_MAX_BYTES),
      publicUrl: `${publicUrl || `http://${headers.get('host')}`}${path}`,
      hashedIp: sessions.hashIp(ip),
    });
    return result instanceof Response ? result : Response.json(result);
  }

  return async (request, connection) => {
    const headers = new Headers({ 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
    let response;
    try {
      response = await handle(request, connection, headers);
    } catch (error) {
      const status = error instanceof HttpError ? error.status : 500;
      if (status === 500) console.error('Unexpected error:', error);
      const message = status === 500 ? 'Internal server error' : error.message;
      response = Response.json({ error: message }, { status });
    }
    response.headers.forEach((value, name) => headers.set(name, value));
    return new Response(request.method === 'HEAD' ? null : response.body, {
      status: response.status,
      headers,
    });
  };
}
