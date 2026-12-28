import { randomBytes } from 'node:crypto';

const MIN_SECRET_LENGTH = 32;

function parseOrigin(value, name) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} contains an invalid address: ${value}`);
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.pathname !== '/') {
    throw new Error(`${name} must contain addresses like https://example.com, got: ${value}`);
  }
  return url.origin;
}

function parseCount(value, name, fallback) {
  if (value === undefined || value === '') return fallback;
  const number = Number(value);
  if (!Number.isInteger(number) || number < 0) throw new Error(`${name} must be a whole number`);
  return number;
}

export function loadConfig(env) {
  const isProduction = env.NODE_ENV === 'production' || Boolean(env.VERCEL);
  if (isProduction && !env.PUBLIC_URL) {
    throw new Error('PUBLIC_URL is required in production, for example https://api.example.com');
  }
  if (isProduction && !env.SESSION_SECRET) throw new Error('SESSION_SECRET is required in production');
  if (env.SESSION_SECRET && env.SESSION_SECRET.length < MIN_SECRET_LENGTH) {
    throw new Error(`SESSION_SECRET must have at least ${MIN_SECRET_LENGTH} characters`);
  }
  return {
    port: parseCount(env.PORT, 'PORT', 5000),
    allowedOrigins: (env.ALLOWED_ORIGINS || 'http://localhost:3000')
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean)
      .map((value) => parseOrigin(value, 'ALLOWED_ORIGINS')),
    // Without it, the address is taken from the Host header, which is only suitable for development
    publicUrl: env.PUBLIC_URL ? parseOrigin(env.PUBLIC_URL, 'PUBLIC_URL') : null,
    trustProxy: parseCount(env.TRUST_PROXY, 'TRUST_PROXY', 0),
    // A random one is fine for development, but ends all sessions on restart
    sessionSecret: env.SESSION_SECRET || randomBytes(32).toString('hex'),
  };
}
