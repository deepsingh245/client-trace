import { HttpError, parseJsonObject } from '../http.js';

const VERDICTS = ['human-like', 'automation', 'ai-agent-like', 'unknown'];
const DECLARED_AGENTS =
  /GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-User|PerplexityBot|Perplexity-User|Googlebot|bingbot/i;
const SCRIPT_CLIENTS =
  /HeadlessChrome|curl\/|wget\/|python-requests|python-httpx|Go-http-client|node-fetch|axios\//i;

/** Signs of automation in the request itself. All of these can be faked or removed. */
export function getServerSignals(headers) {
  const userAgent = headers.get('user-agent') || '';
  const signals = [];
  if (!userAgent) signals.push('missing-user-agent');
  if (DECLARED_AGENTS.test(userAgent)) signals.push('declared-agent');
  if (SCRIPT_CLIENTS.test(userAgent)) signals.push('script-client');
  if (!headers.get('accept-language')) signals.push('missing-accept-language');
  // Web Bot Auth. The signature is not checked here, so this is only a claim
  if (headers.get('signature-agent')) signals.push('claims-agent-identity');
  return signals;
}

export const visitorRoutes = {
  'POST /api/visitor': {
    handler: ({ headers, body }) => {
      const { verdict } = parseJsonObject(body);
      if (!VERDICTS.includes(verdict)) {
        throw new HttpError(400, `verdict must be one of: ${VERDICTS.join(', ')}`);
      }
      const serverSignals = getServerSignals(headers);
      const isSuspicious = ['automation', 'ai-agent-like'].includes(verdict) || serverSignals.length > 0;

      let note = 'No sign of automation. This is not proof that the visitor is human.';
      if (isSuspicious) note = 'Signs of automation. Ask for an extra check instead of blocking.';
      else if (verdict === 'unknown') {
        note = 'Not enough evidence either way. Ask for an extra check before a sensitive action.';
      }
      return {
        browserVerdict: verdict,
        serverSignals,
        suggestion: isSuspicious ? 'extra-check' : 'allow',
        note,
      };
    },
  },

  // Browsers send reports in several formats. The demo only confirms that they arrive
  'POST /api/reports': {
    handler: ({ body }) => {
      try {
        JSON.parse(body.toString('utf8'));
      } catch {
        throw new HttpError(400, 'Report must be valid JSON');
      }
      return new Response(null, { status: 204 });
    },
  },
};
