export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
}

export async function readBody(req, maxBytes) {
  const tooLarge = () => new HttpError(413, `Request body is larger than ${maxBytes} bytes`);
  if (Number(req.headers['content-length']) > maxBytes) throw tooLarge();

  const chunks = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > maxBytes) throw tooLarge();
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/** Parses a body that must be a JSON object. */
export function parseJsonObject(body) {
  let data;
  try {
    data = JSON.parse(body.toString('utf8'));
  } catch {
    throw new HttpError(400, 'Request body must be valid JSON');
  }
  if (typeof data !== 'object' || data === null || Array.isArray(data)) {
    throw new HttpError(400, 'Request body must be a JSON object');
  }
  return data;
}

/** Adds CORS headers. Returns false if the website is not allowed. */
export function applyCors(req, res, allowedOrigins) {
  res.setHeader('Vary', 'Origin');
  const { origin } = req.headers;
  if (!origin) return true; // Not a cross-site browser request
  if (!allowedOrigins.includes(origin)) return false;

  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, POST');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Session-Id, X-Request-Proof');
  res.setHeader('Access-Control-Expose-Headers', 'Via, X-Forwarded-For');
  res.setHeader('Access-Control-Max-Age', '600');
  // Lets detectTimingAnomalies() read DNS and first-byte times across sites
  res.setHeader('Timing-Allow-Origin', origin);
  return true;
}

/**
 * Client address. X-Forwarded-For can be forged, so only the entries added by
 * the configured number of trusted proxies are used, counted from the right.
 */
export function getClientIp(req, trustProxy) {
  const direct = req.socket.remoteAddress || 'unknown';
  if (trustProxy === 0) return direct;
  const forwarded = String(req.headers['x-forwarded-for'] || '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  return forwarded.at(-trustProxy) || direct;
}
