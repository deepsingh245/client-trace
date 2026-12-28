import { detectNetworkAPITampering, verifyBundleIntegrity } from 'client-trace';
import { backendAddress, request } from '../api.js';

async function checkBundle(path) {
  const { sha256 } = await request('/api/integrity/hash');
  const raw = await verifyBundleIntegrity(await backendAddress(path), sha256);
  if (raw.error) throw new Error(raw.error);
  return {
    tone: raw.integrityOk ? 'ok' : 'found',
    title: raw.integrityOk ? 'The file is unchanged' : 'The file was changed',
    rows: [
      ['Expected', sha256],
      ['Received', raw.actualHash],
    ],
    raw,
  };
}

const bundle = {
  id: 'bundle',
  title: 'File integrity',
  text: 'Downloads a script and compares its SHA-256 hash with the one you expect. In a real app, the expected hash comes from your build.',
  needsBackend: true,
  code: `
const { integrityOk } = await verifyBundleIntegrity('/app.js', expectedHash);`,
  actions: [
    { label: 'Check the good file', run: () => checkBundle('/api/integrity/bundle') },
    {
      label: 'Check a changed file',
      simulated: true,
      run: () => checkBundle('/api/integrity/bundle-tampered'),
    },
  ],
};

function checkNetworkFunctions() {
  const raw = detectNetworkAPITampering();
  return {
    tone: raw.tampered ? 'found' : 'ok',
    title: raw.tampered ? 'A network function was replaced' : 'fetch and XMLHttpRequest are original',
    text: raw.tampered
      ? 'Monitoring tools and browser extensions also do this, so check who did it before you react.'
      : undefined,
    rows: raw.tampered ? [['Replaced', raw.tamperedFunctions.join(', ')]] : [],
    raw,
  };
}

const functions = {
  id: 'functions',
  title: 'Replaced network functions',
  text: 'Malicious scripts can replace fetch to read everything your page sends. This check notices it.',
  code: `
const { tampered, tamperedFunctions } = detectNetworkAPITampering();`,
  actions: [
    { label: 'Check the functions', run: checkNetworkFunctions },
    {
      label: 'Replace fetch first',
      simulated: true,
      run: () => {
        const original = window.fetch;
        window.fetch = (...args) => original(...args);
        try {
          return checkNetworkFunctions();
        } finally {
          window.fetch = original; // Later demos need the real one
        }
      },
    },
  ],
};

export const integrityDemos = [bundle, functions];
