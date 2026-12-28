import { Readable } from 'node:stream';

/** Connects the app, which uses web-standard requests and responses, to a Node.js server. */
export function toNodeHandler(app) {
  return async (req, res) => {
    let response;
    try {
      const hasBody = !['GET', 'HEAD'].includes(req.method);
      const request = new Request('http://localhost', {
        method: req.method,
        headers: Object.entries(req.headersDistinct).flatMap(([name, values]) =>
          values.map((value) => [name, value]),
        ),
        body: hasBody ? Readable.toWeb(Readable.from(req.iterator({ destroyOnReturn: false }))) : undefined,
        duplex: 'half',
      });
      response = await app(request, { path: req.url, ip: req.socket.remoteAddress || 'unknown' });
    } catch {
      response = new Response(null, { status: 400 }); // For example the method TRACE
    }

    if (!req.complete) {
      // The rest of the body is not wanted
      response.headers.set('Connection', 'close');
      res.once('finish', () => setTimeout(() => req.destroy(), 100));
    }
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  };
}
