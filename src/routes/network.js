export const networkRoutes = {
  'GET /api/health': { handler: () => ({ status: 'ok' }) },

  // The hosting platform's own proxy headers are not repeated, or every visitor would look proxied
  'GET /api/network/proxy': {
    handler: ({ responseHeaders, url }) => {
      const simulated = url.searchParams.get('simulate') === 'true';
      if (simulated) {
        responseHeaders.set('Via', '1.1 simulated-proxy');
        responseHeaders.set('X-Forwarded-For', '203.0.113.195'); // Reserved for documentation
      }
      return { simulated };
    },
  },

  'GET /api/network/timing': { handler: () => ({ timestamp: Date.now() }) },
};
