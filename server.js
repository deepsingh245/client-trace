import { createServer } from 'node:http';
import { createApp } from './src/app.js';
import { loadConfig } from './src/config.js';
import { toNodeHandler } from './src/node.js';

const config = loadConfig(process.env);
const server = createServer(toNodeHandler(createApp(config)));
server.requestTimeout = 15_000;
server.headersTimeout = 10_000;

server.listen(config.port, () => {
  console.log(`client-trace demo server listening on port ${config.port}`);
  console.log(`Allowed websites: ${config.allowedOrigins.join(', ')}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => {
    server.close(() => process.exit(0));
    server.closeIdleConnections();
    setTimeout(() => process.exit(0), 5000).unref();
  });
}
