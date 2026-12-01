/**
 * Property 9: Request handling never throws past the top-level handler.
 *
 * **Validates: Requirements 5.9**
 *
 * `createRequestHandler` is driven with injected dependencies that fail in
 * arbitrary ways, and with arbitrary methods, URLs, headers and bodies. The
 * returned promise must always resolve and the response must always be
 * finished with a valid HTTP status. A regression test replays the
 * `Host: a b` request that used to crash the listener and then checks that
 * `/healthz` still answers 200 on the same handler.
 *
 * All values are synthetic placeholders.
 */
import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { Readable } from 'node:stream';
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createRequestHandler, type RequestHandlerDeps } from '../http-listener.js';

type Fault = 'none' | 'throw' | 'reject';

interface FakeRes {
  res: ServerResponse;
  status: () => number | undefined;
  ended: () => boolean;
  body: () => string;
}

function fakeRes(): FakeRes {
  const headers = new Map<string, string>();
  let status: number | undefined;
  let ended = false;
  let body = '';
  const self = {
    headersSent: false,
    writableEnded: false,
    setHeader(name: string, value: string) {
      headers.set(name.toLowerCase(), value);
    },
    hasHeader(name: string) {
      return headers.has(name.toLowerCase());
    },
    writeHead(code: number) {
      status = code;
      self.headersSent = true;
      return self;
    },
    end(chunk?: string) {
      if (typeof chunk === 'string') body += chunk;
      if (status === undefined) status = 200;
      self.headersSent = true;
      self.writableEnded = true;
      ended = true;
      return self;
    }
  };
  return {
    res: self as unknown as ServerResponse,
    status: () => status,
    ended: () => ended,
    body: () => body
  };
}

function fakeReq(init: {
  method: string;
  url: string | undefined;
  headers: Record<string, string>;
  body: string;
}): IncomingMessage {
  const req = Readable.from(init.body.length > 0 ? [Buffer.from(init.body, 'utf8')] : []) as unknown as IncomingMessage;
  req.method = init.method;
  req.url = init.url;
  req.headers = init.headers;
  return req;
}

function inject(fault: Fault, label: string): void {
  if (fault === 'throw') throw new TypeError(`injected ${label}`);
}

function makeDeps(faults: {
  auth: Fault;
  allow: boolean;
  sse: Fault;
  session: Fault;
  principal: Fault;
  post: Fault;
  onError: Fault;
}): RequestHandlerDeps {
  return {
    config: { allowedHosts: ['localhost', '127.0.0.1'], allowedOrigins: ['https://app.example.test'] },
    authenticate: () => {
      inject(faults.auth, 'auth');
      return { allowed: faults.allow };
    },
    openSseSession: async (_req, res) => {
      if (faults.sse !== 'none') throw new Error('injected sse');
      res.writeHead(200).end('sse');
    },
    getSession: () => {
      inject(faults.session, 'session');
      return {
        handlePostMessage: async (_req, res) => {
          if (faults.post !== 'none') throw new RangeError('injected post');
          res.writeHead(202).end('Accepted');
        }
      };
    },
    runAsPrincipal: async (_p, fn) => {
      if (faults.principal !== 'none') throw new Error('injected principal');
      return fn();
    },
    onError: () => {
      inject(faults.onError, 'onError');
    }
  };
}

const faultArb = fc.constantFrom<Fault>('none', 'throw', 'reject');
const asyncFaultArb = fc.constantFrom<Fault>('none', 'reject');

const methodArb = fc.oneof(
  fc.constantFrom('GET', 'POST', 'OPTIONS', 'PUT', 'DELETE', 'HEAD', 'PATCH'),
  fc.stringMatching(/^[A-Z]{1,8}$/)
);

const urlArb = fc.oneof(
  fc.constantFrom('/', '/healthz', '/sse', '/mcp', '/mcp?sessionId=abc', '//evil.test/x', 'http://x/y', '/%', '/%zz', '?', '*'),
  fc.string({ maxLength: 40 }),
  fc.string({ maxLength: 20 }).map((s) => `/${s}`),
  fc.string({ maxLength: 20 }).map((s) => `/mcp?sessionId=${s}`),
  fc.constant(undefined)
);

const hostArb = fc.oneof(
  fc.constantFrom('localhost', 'localhost:8080', '127.0.0.1', 'a b', 'user@localhost', '', '[::1', 'evil.test'),
  fc.string({ maxLength: 20 })
);

const originArb = fc.oneof(
  fc.constant(undefined),
  fc.constantFrom('https://app.example.test', 'null', '', 'https://evil.test'),
  fc.string({ maxLength: 20 })
);

const contentTypeArb = fc.constantFrom<string | undefined>(
  undefined,
  'application/json',
  'application/json; charset=utf-8',
  'text/plain'
);

const bodyArb = fc.oneof(
  fc.constantFrom('', '{', 'null', '[]', '{"jsonrpc":"2.0","method":"ping","id":1}', '{"jsonrpc":"2.0","id":1,"result":{}}'),
  fc.string({ maxLength: 60 }),
  fc.json()
);

describe('Property 9: request handling never throws past the top-level handler', () => {
  test('handler resolves and finishes the response for arbitrary requests and dependency faults', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.record({
          method: methodArb,
          url: urlArb,
          host: fc.option(hostArb, { nil: undefined }),
          origin: originArb,
          contentType: contentTypeArb,
          body: bodyArb
        }),
        fc.record({
          auth: faultArb,
          allow: fc.boolean(),
          sse: asyncFaultArb,
          session: faultArb,
          principal: asyncFaultArb,
          post: asyncFaultArb,
          onError: faultArb
        }),
        async (reqInit, faults) => {
          const headers: Record<string, string> = {};
          if (reqInit.host !== undefined) headers.host = reqInit.host;
          if (reqInit.origin !== undefined) headers.origin = reqInit.origin;
          if (reqInit.contentType !== undefined) headers['content-type'] = reqInit.contentType;
          headers.authorization = 'Bearer placeholder';

          const handler = createRequestHandler(makeDeps(faults));
          const out = fakeRes();
          const req = fakeReq({ method: reqInit.method, url: reqInit.url, headers, body: reqInit.body });

          // Must resolve: a rejection fails the property.
          await handler(req, out.res);

          expect(out.ended()).toBe(true);
          const status = out.status();
          expect(status).toBeGreaterThanOrEqual(200);
          expect(status).toBeLessThan(600);
        }
      ),
      { numRuns: 300 }
    );
  });

  test('the handler stays usable after a failing request', async () => {
    await fc.assert(
      fc.asyncProperty(hostArb, urlArb, async (badHost, badUrl) => {
        const handler = createRequestHandler(
          makeDeps({ auth: 'throw', allow: true, sse: 'reject', session: 'throw', principal: 'reject', post: 'reject', onError: 'throw' })
        );
        const first = fakeRes();
        await handler(fakeReq({ method: 'GET', url: badUrl, headers: badHost === undefined ? {} : { host: badHost }, body: '' }), first.res);
        expect(first.ended()).toBe(true);

        const health = fakeRes();
        await handler(fakeReq({ method: 'GET', url: '/healthz', headers: { host: 'localhost' }, body: '' }), health.res);
        expect(health.status()).toBe(200);
        expect(health.body()).toBe('ok');
      }),
      { numRuns: 100 }
    );
  });

  test('regression: "Host: a b" is rejected without crashing and /healthz still answers 200', async () => {
    const errors: string[] = [];
    const handler = createRequestHandler({
      ...makeDeps({ auth: 'none', allow: true, sse: 'none', session: 'none', principal: 'none', post: 'none', onError: 'none' }),
      onError: (c) => void errors.push(c)
    });

    // Handler level.
    const bad = fakeRes();
    await handler(fakeReq({ method: 'GET', url: '/healthz', headers: { host: 'a b' }, body: '' }), bad.res);
    expect(bad.status()).toBe(403);
    const good = fakeRes();
    await handler(fakeReq({ method: 'GET', url: '/healthz', headers: { host: 'localhost' }, body: '' }), good.res);
    expect(good.status()).toBe(200);
    expect(good.body()).toBe('ok');

    // Real loopback listener.
    const server = createServer((req, res) => void handler(req, res));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as AddressInfo).port;
    const get = (host: string) =>
      new Promise<{ status: number; body: string }>((resolve, reject) => {
        const r = httpRequest({ host: '127.0.0.1', port, path: '/healthz', method: 'GET', headers: { Host: host } }, (res) => {
          let body = '';
          res.setEncoding('utf8');
          res.on('data', (c: string) => (body += c));
          res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
        });
        r.on('error', reject);
        r.end();
      });
    try {
      const first = await get('a b');
      expect([400, 403]).toContain(first.status);
      const second = await get('localhost');
      expect(second.status).toBe(200);
      expect(second.body).toBe('ok');
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
