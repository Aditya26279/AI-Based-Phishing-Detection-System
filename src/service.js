import { createServer } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { InputError, MAX_BYTES, parseMessage, scan } from './detector.js';

const digest = text => createHash('sha256').update(text).digest();
const localHost = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$/iu;

function send(response, status, body, close = false) {
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...(close ? { connection: 'close' } : {}),
  });
  response.end(JSON.stringify(body) + '\n');
}

export function makeService(model, token = '') {
  const expected = token ? digest(token) : null;
  const server = createServer({
    headersTimeout: 5000, requestTimeout: 10000, connectionsCheckingInterval: 1000,
    keepAliveTimeout: 5000, maxHeaderSize: 8192,
  });
  server.maxConnections = 100;
  server.setTimeout(12000);

  async function handle(request, response) {
    if (!expected && (request.headersDistinct.host?.length !== 1 ||
        !localHost.test(request.headers.host))) {
      send(response, 403, { error: 'A loopback Host is required for tokenless requests' }, true);
      return;
    }
    if (request.method === 'GET' && request.url === '/health') {
      const hasBody = Boolean(request.headers.expect || request.headers['transfer-encoding'] ||
        Number(request.headers['content-length']) > 0);
      send(response, 200, { status: 'ok' }, hasBody);
      return;
    }
    if (request.method !== 'POST' || request.url !== '/scan') {
      send(response, 404, { error: 'Route not found' }, true);
      return;
    }
    const bearer = request.headers.authorization?.match(/^Bearer +([A-Za-z0-9._~-]+)$/iu)?.[1] ?? '';
    if (expected && (request.headersDistinct.authorization?.length !== 1 ||
        !timingSafeEqual(expected, digest(bearer)))) {
      response.setHeader('www-authenticate', 'Bearer');
      send(response, 401, { error: 'Bearer token required' }, true);
      return;
    }
    if (request.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
      send(response, 415, { error: 'Content-Type must be application/json' }, true);
      return;
    }
    if (request.headers['content-encoding'] &&
        request.headers['content-encoding'].toLowerCase() !== 'identity') {
      send(response, 415, { error: 'Send the request body as uncompressed JSON' }, true);
      return;
    }
    if (Number(request.headers['content-length']) > MAX_BYTES) {
      send(response, 413, { error: 'Message exceeds 64 KiB' }, true);
      return;
    }

    try {
      if (request.headers.expect) response.writeContinue();
      const chunks = [];
      let size = 0;
      for await (const chunk of request.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > MAX_BYTES) {
          send(response, 413, { error: 'Message exceeds 64 KiB' }, true);
          return;
        }
        chunks.push(chunk);
      }
      send(response, 200, scan(parseMessage(Buffer.concat(chunks)), model));
    } catch (error) {
      if (response.destroyed || response.headersSent) return;
      const invalid = error instanceof InputError;
      send(response, invalid ? 400 : 500, { error: invalid ? error.message : 'Scan failed' }, true);
    }
  }

  server.on('request', handle);
  server.on('checkContinue', handle);
  return server;
}

