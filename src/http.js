export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export async function readBody(request, maxBytes) {
  const tooLarge = () => new HttpError(413, `Request body is larger than ${maxBytes} bytes`);
  if (Number(request.headers.get('content-length')) > maxBytes) throw tooLarge();

  if (!request.body) return Buffer.alloc(0);
  const chunks = [];
  let size = 0;
  for await (const chunk of request.body) {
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
export function applyCors(headers, responseHeaders, allowedOrigins) {
  responseHeaders.set('Vary', 'Origin');
  const origin = headers.get('origin');
  if (!origin) return true; // Not a cross-site browser request
  if (!allowedOrigins.includes(origin)) return false;

  responseHeaders.set('Access-Control-Allow-Origin', origin);
  responseHeaders.set('Access-Control-Allow-Methods', 'GET, HEAD, POST');
  responseHeaders.set('Access-Control-Allow-Headers', 'Content-Type, X-Session-Id, X-Request-Proof');
  responseHeaders.set('Access-Control-Expose-Headers', 'Via, X-Forwarded-For');
  responseHeaders.set('Access-Control-Max-Age', '600');
  // Lets detectTimingAnomalies() read DNS and first-byte times across sites
  responseHeaders.set('Timing-Allow-Origin', origin);
  return true;
}

/**
 * Client address. X-Forwarded-For can be forged, so only the entries added by
 * the configured number of trusted proxies are used, counted from the right.
 */
export function getClientIp(headers, direct, trustProxy) {
  if (trustProxy === 0) return direct;
  const forwarded = (headers.get('x-forwarded-for') || '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  return forwarded.at(-trustProxy) || direct;
}
