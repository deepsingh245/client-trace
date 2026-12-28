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
  if (env.NODE_ENV === 'production' && !env.PUBLIC_URL) {
    throw new Error('PUBLIC_URL is required in production, for example https://api.example.com');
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
  };
}
