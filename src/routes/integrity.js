import { createHash } from 'node:crypto';

const BUNDLE = "console.log('Valid Bundle');";
const TAMPERED_BUNDLE = `${BUNDLE}\n// This line was added by an attacker`;
const BUNDLE_HASH = createHash('sha256').update(BUNDLE).digest('hex');

const sendScript =
  (content) =>
  ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'text/javascript' });
    res.end(content);
  };

export const integrityRoutes = {
  'GET /api/integrity/bundle': { handler: sendScript(BUNDLE) },
  'GET /api/integrity/bundle-tampered': { handler: sendScript(TAMPERED_BUNDLE) },
  // In a real app, the hash comes from your build, not from the server that sends the bundle
  'GET /api/integrity/hash': { handler: () => ({ sha256: BUNDLE_HASH }) },
};
