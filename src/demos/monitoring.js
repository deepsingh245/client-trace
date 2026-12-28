import {
  checkSecurityHeaders,
  checkStorageIntegrity,
  getScriptInventory,
  listenForPolicyReports,
  monitorStorage,
  startScriptMonitoring,
} from 'client-trace';
import { isOnline, request } from '../api.js';
import { wait } from '../ui.js';

const PAGE_SCRIPTS = import.meta.env.DEV ? ['/@vite/*', '/src/*', '/node_modules/*'] : ['./assets/*'];

/** Starts early, so scripts added later are noticed. */
export function startPageMonitoring() {
  startScriptMonitoring({ allowed: PAGE_SCRIPTS });
}

// The page's policy only accepts script addresses made here
const trustedUrls = window.trustedTypes?.createPolicy('client-trace-demo', {
  createScriptURL: (url) => {
    if (url !== './unknown-script.js') throw new TypeError(`Script not allowed: ${url}`);
    return url;
  },
});

const shorten = (src) => (src ? new URL(src).pathname : 'Inline script');

async function listScripts() {
  const raw = await getScriptInventory();
  const unknown = raw.filter((script) => !script.authorized);
  return {
    tone: unknown.length ? 'found' : 'ok',
    title: unknown.length
      ? `Scripts not on your list: ${unknown.length} of ${raw.length}`
      : 'Every script is on your list',
    text: unknown.length
      ? 'In a real site, this could be a stolen tag manager account or a changed third-party script.'
      : undefined,
    rows: raw.map((script) => [script.authorized ? 'Expected' : 'Unknown', shorten(script.src)]),
    raw,
  };
}

const scripts = {
  id: 'scripts',
  title: 'Script inventory',
  text: 'Lists every script on the page and marks the ones you did not approve. Payment pages need this kind of list under PCI DSS.',
  code: `
startScriptMonitoring({
  allowed: ['/assets/*', 'https://js.stripe.com/*'],
  onChange: ({ type, script }) => report(type, script),
});

const scripts = await getScriptInventory();`,
  actions: [
    { label: 'List the scripts', run: listScripts },
    {
      label: 'Add an unknown script',
      simulated: true,
      run: async () => {
        const url = './unknown-script.js';
        const script = document.createElement('script');
        script.src = trustedUrls ? trustedUrls.createScriptURL(url) : url;
        document.head.append(script);
        await wait(50);
        script.remove(); // Still listed, because monitoring saw it
        return listScripts();
      },
    },
  ],
};

const headers = {
  id: 'headers',
  title: 'Security headers',
  text: 'Checks the headers this browser really received. A proxy, a CDN or a wrong setting can remove them on the way.',
  code: `
await checkSecurityHeaders('/', {
  'x-content-type-options': 'nosniff',
  'x-frame-options': /DENY|SAMEORIGIN/,
  'strict-transport-security': true, // Any value
});`,
  actions: [
    {
      label: 'Check this page',
      run: async () => {
        const expected = {
          'x-content-type-options': 'nosniff',
          'x-frame-options': /DENY|SAMEORIGIN/i,
          'referrer-policy': true,
          ...(window.location.protocol === 'https:' ? { 'strict-transport-security': true } : {}),
        };
        const raw = await checkSecurityHeaders(window.location.pathname, expected);
        if (raw.error) throw new Error(raw.error);
        const count = raw.missing.length + raw.changed.length;
        return {
          tone: raw.ok ? 'ok' : 'found',
          title: raw.ok
            ? 'All expected headers arrived'
            : `Headers that need attention: ${count} of ${Object.keys(expected).length}`,
          text: raw.ok ? undefined : 'This checks the demo page itself. Its host sets these headers.',
          rows: Object.keys(expected).map((name) => {
            const change = raw.changed.find((header) => header.name === name);
            if (change) return [name, `Unexpected: ${change.actual}`];
            return [name, raw.missing.includes(name) ? 'Missing' : 'Present'];
          }),
          raw,
        };
      },
    },
  ],
};

const hasPolicy = () => document.querySelector('meta[http-equiv="Content-Security-Policy"]') !== null;

/** Runs something the page's policy forbids and returns the reports. */
async function collectReports(breakRule) {
  if (!hasPolicy()) {
    return {
      tone: 'info',
      title: 'No policy in development mode',
      text: 'The built page has a strict policy. Run "npm run build" and "npm run preview" to try this.',
    };
  }
  const raw = [];
  const stop = listenForPolicyReports((report) => raw.push(report));
  try {
    breakRule();
  } catch {
    // Trusted Types blocks by throwing
  }
  await wait(300);
  stop();
  if (raw.length === 0) {
    return { tone: 'info', title: 'No report arrived', text: 'This browser may not support this rule.' };
  }
  let delivery = 'No, the backend is not available';
  if (isOnline()) {
    delivery = await request('/api/reports', { method: 'POST', body: JSON.stringify(raw) }).then(
      () => 'Yes',
      (error) => `No: ${error.message}`,
    );
  }
  return {
    tone: 'found',
    title: 'Blocked and reported',
    rows: [
      ['Rule', raw[0].directive],
      ['Blocked', raw[0].type === 'trusted-types' ? 'Text used as HTML' : raw[0].blockedURL],
      ['Sent to the server', delivery],
    ],
    raw,
  };
}

const policies = {
  id: 'policies',
  title: 'Policy violations',
  text: 'This page has a strict Content-Security-Policy with Trusted Types. Each button breaks one rule. The browser blocks it, and client-trace reports it.',
  code: `
const stop = listenForPolicyReports((report) => {
  navigator.sendBeacon('/api/reports', JSON.stringify(report));
});`,
  actions: [
    {
      label: 'Load a foreign image',
      simulated: true,
      run: () => collectReports(() => (new Image().src = 'https://tracker.example/pixel.png')),
    },
    {
      label: 'Insert text as HTML',
      simulated: true,
      run: () => collectReports(() => (document.createElement('div').innerHTML = '<b>unsafe</b>')),
    },
  ],
};

const STORAGE_KEY = 'client-trace-demo-role';

async function checkStorage(changeValue) {
  localStorage.setItem(STORAGE_KEY, 'viewer');
  await monitorStorage([STORAGE_KEY]);
  if (changeValue) localStorage.setItem(STORAGE_KEY, 'admin');
  const raw = await checkStorageIntegrity();
  localStorage.removeItem(STORAGE_KEY);
  return {
    tone: raw.storageTampered ? 'found' : 'ok',
    title: raw.storageTampered ? 'A stored value was changed' : 'The stored value is unchanged',
    rows: [
      ['Key', STORAGE_KEY],
      ['Value', changeValue ? 'viewer, changed to admin' : 'viewer'],
    ],
    raw,
  };
}

const storage = {
  id: 'storage',
  title: 'Changed storage',
  text: 'Remembers a checksum of values in localStorage and notices when something else changes them.',
  code: `
await monitorStorage(['role']);
// Later
const { storageTampered, tamperedKeys } = await checkStorageIntegrity();`,
  actions: [
    { label: 'Check a stored value', run: () => checkStorage(false) },
    { label: 'Change it first', simulated: true, run: () => checkStorage(true) },
  ],
};

export const monitoringDemos = [scripts, headers, policies, storage];
