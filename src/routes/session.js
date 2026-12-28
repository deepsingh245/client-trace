import { verifyRequestProof } from 'client-trace/server.js';
import { HttpError } from '../http.js';

export const sessionRoutes = {
  // Stands in for a sign-in: the key registered here must sign every later request
  'POST /api/session': {
    limit: 20,
    handler: async ({ method, headers, body, store, sessions, publicUrl, hashedIp }) => {
      const result = await verifyRequestProof({
        proof: headers.get('x-request-proof'),
        method,
        url: publicUrl,
        body,
        expectedThumbprint: null,
        consumeNonce: store.nonceConsumer('registration'),
      });
      if (!result.valid) throw new HttpError(401, `Request proof rejected: ${result.reason}`);

      const session = sessions.create({ thumbprint: result.thumbprint, hashedIp });
      return {
        sessionId: session.id,
        secret: session.secret,
        hashedIp,
        expiresAt: session.expiresAt,
      };
    },
  },
};
