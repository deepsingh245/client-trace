import { verifyRequestProof } from 'client-trace/server.js';
import { HttpError } from '../http.js';

export const sessionRoutes = {
  // Stands in for a sign-in: the key registered here must sign every later request
  'POST /api/session': {
    limit: 20,
    handler: async ({ req, body, store, publicUrl, hashedIp }) => {
      const result = await verifyRequestProof({
        proof: req.headers['x-request-proof'],
        method: req.method,
        url: publicUrl,
        body,
        expectedThumbprint: null,
        consumeNonce: store.nonceConsumer('registration'),
      });
      if (!result.valid) throw new HttpError(401, `Request proof rejected: ${result.reason}`);

      const session = store.createSession({ thumbprint: result.thumbprint, hashedIp });
      return {
        sessionId: session.id,
        secret: session.secret,
        hashedIp,
        expiresAt: session.expiresAt,
      };
    },
  },
};
