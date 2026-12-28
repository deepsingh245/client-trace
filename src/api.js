import { createRequestSigner } from 'client-trace';

export const BACKEND_URL = __BACKEND_URL__;
const TIMEOUT_MS = 10_000;

let status = BACKEND_URL ? 'checking' : 'not-set';
let onStatusChange = () => {};
let sessionPromise = null;

function setStatus(next) {
  status = next;
  onStatusChange(status);
}

export function watchStatus(callback) {
  onStatusChange = callback;
  callback(status);
}

export const isOnline = () => status === 'online';

class ApiError extends Error {
  constructor(message, httpStatus) {
    super(message);
    this.httpStatus = httpStatus;
  }
}

export async function request(path, { method = 'GET', body, headers } = {}) {
  if (!BACKEND_URL) throw new ApiError('This page was built without a backend address.');
  let response;
  try {
    response = await fetch(BACKEND_URL + path, {
      method,
      body,
      headers: body === undefined ? headers : { 'Content-Type': 'application/json', ...headers },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch {
    setStatus('offline');
    throw new ApiError('The backend did not answer. It may be offline, or not allow this website.');
  }
  setStatus('online');
  const data = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) {
    throw new ApiError(
      data?.error || `The backend answered with status ${response.status}.`,
      response.status,
    );
  }
  return data;
}

export async function checkBackend() {
  if (!BACKEND_URL) return;
  setStatus('checking');
  await request('/api/health').catch(() => {});
}

/** Address of a file or endpoint that the library itself will request. Fails early when offline. */
export async function backendAddress(path) {
  await request('/api/health');
  return BACKEND_URL + path;
}

async function createSession() {
  const signer = await createRequestSigner();
  const body = '{}';
  const proof = await signer.sign({ method: 'POST', url: `${BACKEND_URL}/api/session`, body });
  const session = await request('/api/session', {
    method: 'POST',
    body,
    headers: { 'X-Request-Proof': proof },
  });

  const post = (path, content, headers) =>
    request(path, {
      method: 'POST',
      body: typeof content === 'string' ? content : JSON.stringify(content),
      headers: { 'X-Session-Id': session.sessionId, ...headers },
    });
  return { ...session, signer, post };
}

/** Runs `use` with a session, and once more with a new one if the session has expired. */
export async function withSession(use) {
  const open = () => {
    sessionPromise ||= createSession().catch((error) => {
      sessionPromise = null;
      throw error;
    });
    return sessionPromise;
  };
  try {
    return await use(await open());
  } catch (error) {
    if (error.httpStatus !== 401) throw error;
    sessionPromise = null;
    return use(await open());
  }
}

const REASONS = {
  malformed: 'it has the wrong format',
  'wrong-key': 'it was signed with a different key',
  'bad-signature': 'the signature does not match the content',
  'method-mismatch': 'it was signed for a different method',
  'url-mismatch': 'it was signed for a different address',
  'body-mismatch': 'the body was changed after signing',
  expired: 'it is too old, or your clock is wrong',
  'issued-in-future': 'its time is in the future, so your clock may be wrong',
  replayed: 'it was already used once',
  'missing-nonce': 'it has no nonce',
  'ip-mismatch': 'it belongs to a different network address',
  'user-agent-mismatch': 'it belongs to a different browser',
  'decryption-failed': 'it was changed, or the secret is wrong',
};

/** Turns `{ valid, reason }` from the backend into a demo result. */
export function describeVerdict(result, acceptedTitle) {
  return {
    tone: result.valid ? 'ok' : 'found',
    title: result.valid
      ? acceptedTitle
      : `The server rejected it: ${REASONS[result.reason] || result.reason}.`,
  };
}
