import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';

/** Entry point on Vercel. vercel.json sends every /api/... request here, with the path in `vercelPath`. */

function start() {
  try {
    return createApp(loadConfig(process.env));
  } catch (error) {
    console.error('Settings are incomplete:', error.message);
    return () =>
      Response.json({ error: 'The server settings are incomplete. See the logs.' }, { status: 500 });
  }
}
const app = start();

/** Restores the address the visitor used, because signatures cover it. */
export function getOriginalPath(address) {
  const url = new URL(address);
  const rewritten = url.searchParams.get('vercelPath');
  // Keeps the rest of the query exactly as it was sent
  const query = url.search
    .slice(1)
    .split('&')
    .filter((part) => part && !part.startsWith('vercelPath='))
    .join('&');
  const path = rewritten === null ? url.pathname : `/api/${rewritten}`;
  return query ? `${path}?${query}` : path;
}

export default {
  fetch: (request) => app(request, { path: getOriginalPath(request.url), ip: 'unknown' }),
};
