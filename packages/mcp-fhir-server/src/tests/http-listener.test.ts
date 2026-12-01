import { describe, test, expect, afterEach } from '@jest/globals';
import { createServer, request as httpRequest, Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  MIN_AUTH_TOKEN_LENGTH,
  createRequestHandler,
  isAllowedHost,
  isAllowedOrigin,
  parseHttpTransportConfig,
  installUnhandledRejectionHandler
} from '../http-listener.js';

const TOKEN = 'x'.repeat(MIN_AUTH_TOKEN_LENGTH);

describe('parseHttpTransportConfig', () => {
  test('unset or empty AUTH_TOKEN fails unless ALLOW_UNAUTHENTICATED_HTTP=true', () => {
    expect(parseHttpTransportConfig({}).ok).toBe(false);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: '' }).ok).toBe(false);
    expect(parseHttpTransportConfig({ ALLOW_UNAUTHENTICATED_HTTP: 'yes' }).ok).toBe(false);
    const open = parseHttpTransportConfig({ ALLOW_UNAUTHENTICATED_HTTP: 'true' });
    expect(open.ok).toBe(true);
    if (open.ok) {
      expect(open.warnings.length).toBeGreaterThan(0);
    }
  });

  test('short token fails, even with the open-bridge flag; error never contains the token', () => {
    const short = 'abc';
    for (const flag of [undefined, 'true']) {
      const r = parseHttpTransportConfig({ AUTH_TOKEN: short, ALLOW_UNAUTHENTICATED_HTTP: flag });
      expect(r.ok).toBe(false);
      if (!r.ok) {
        expect(r.errors.join('\n')).not.toContain(short + short);
      }
    }
    expect(parseHttpTransportConfig({ AUTH_TOKEN: 'x'.repeat(MIN_AUTH_TOKEN_LENGTH - 1) }).ok).toBe(false);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: TOKEN }).ok).toBe(true);
  });

  test('binds 127.0.0.1:8080 by default and honours HOST/PORT', () => {
    const d = parseHttpTransportConfig({ AUTH_TOKEN: TOKEN });
    expect(d.ok && d.config.host).toBe('127.0.0.1');
    expect(d.ok && d.config.port).toBe(8080);
    const c = parseHttpTransportConfig({ AUTH_TOKEN: TOKEN, HOST: '0.0.0.0', PORT: '9090' });
    expect(c.ok && c.config.host).toBe('0.0.0.0');
    expect(c.ok && c.config.port).toBe(9090);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: TOKEN, PORT: '70000' }).ok).toBe(false);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: TOKEN, HOST: 'a b' }).ok).toBe(false);
  });

  test('rejects wildcard allow-list entries', () => {
    expect(parseHttpTransportConfig({ AUTH_TOKEN: TOKEN, ALLOWED_HOSTS: '*' }).ok).toBe(false);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: TOKEN, ALLOWED_ORIGINS: '*' }).ok).toBe(false);
    expect(parseHttpTransportConfig({ AUTH_TOKEN: TOKEN, ALLOWED_ORIGINS: 'null' }).ok).toBe(false);
  });
});

describe('isAllowedHost / isAllowedOrigin', () => {
  const hosts = ['localhost', '127.0.0.1', '[::1]', 'mcp.example.test:8443'];
  test('Host membership is exact', () => {
    expect(isAllowedHost('localhost:8080', hosts)).toBe(true);
    expect(isAllowedHost('LOCALHOST', hosts)).toBe(true);
    expect(isAllowedHost('[::1]:80', hosts)).toBe(true);
    expect(isAllowedHost('mcp.example.test:8443', hosts)).toBe(true);
    expect(isAllowedHost('mcp.example.test:1', hosts)).toBe(false);
    expect(isAllowedHost('evil.test', hosts)).toBe(false);
    expect(isAllowedHost('localhost.evil.test', hosts)).toBe(false);
    expect(isAllowedHost('a b', hosts)).toBe(false);
    expect(isAllowedHost('user@localhost', hosts)).toBe(false);
    expect(isAllowedHost('', hosts)).toBe(false);
    expect(isAllowedHost(undefined, hosts)).toBe(false);
  });

  test('Origin: absent allowed, present must be listed', () => {
    const origins = ['https://app.example.test'];
    expect(isAllowedOrigin(undefined, origins)).toBe(true);
    expect(isAllowedOrigin('https://APP.example.test', origins)).toBe(true);
    expect(isAllowedOrigin('https://app.example.test.evil.test', origins)).toBe(false);
    expect(isAllowedOrigin('null', origins)).toBe(false);
    expect(isAllowedOrigin('', origins)).toBe(false);
    expect(isAllowedOrigin('https://app.example.test', [])).toBe(false);
  });
});

describe('createRequestHandler', () => {
  let server: Server | undefined;
  afterEach(async () => {
    await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
    server = undefined;
  });

  async function start(overrides: Partial<Parameters<typeof createRequestHandler>[0]> = {}) {
    const errors: string[] = [];
    const posted: unknown[] = [];
    const handler = createRequestHandler({
      config: { allowedHosts: ['localhost', '127.0.0.1'], allowedOrigins: ['https://app.example.test'] },
      authenticate: (req) => ({ allowed: req.headers.authorization === `Bearer ${TOKEN}` }),
      openSseSession: async () => {
        throw new Error('connect failed with secret detail');
      },
      getSession: (id) =>
        id === 'ok'
          ? {
              handlePostMessage: async (_req, res, body) => {
                posted.push(body);
                res.writeHead(202).end('Accepted');
              }
            }
          : undefined,
      runAsPrincipal: (_p, fn) => fn(),
      onError: (c) => void errors.push(c),
      ...overrides
    });
    server = createServer((req, res) => void handler(req, res));
    await new Promise<void>((r) => server!.listen(0, '127.0.0.1', () => r()));
    return { port: (server.address() as AddressInfo).port, errors, posted };
  }

  function send(
    port: number,
    opts: { method?: string; path?: string; headers?: Record<string, string>; body?: string }
  ): Promise<{ status: number; headers: Record<string, unknown>; text: string }> {
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        { host: '127.0.0.1', port, method: opts.method ?? 'GET', path: opts.path ?? '/', headers: opts.headers },
        (res) => {
          let text = '';
          res.on('data', (c) => (text += c));
          res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text }));
        }
      );
      req.on('error', reject);
      req.end(opts.body);
    });
  }

  const auth = { authorization: `Bearer ${TOKEN}`, host: 'localhost' };

  test('healthz carries nosniff and no-store, no self-attesting or XSS headers', async () => {
    const { port } = await start();
    const r = await send(port, { path: '/healthz', headers: { host: 'localhost' } });
    expect(r.status).toBe(200);
    expect(r.headers['x-content-type-options']).toBe('nosniff');
    expect(r.headers['cache-control']).toBe('no-store');
    expect(r.headers['x-healthcare-compliant']).toBeUndefined();
    expect(r.headers['x-phi-protection']).toBeUndefined();
    expect(r.headers['x-xss-protection']).toBeUndefined();
    expect(r.headers['strict-transport-security']).toBeUndefined();
    expect(r.headers['access-control-allow-origin']).toBeUndefined();
  });

  test('disallowed Host or Origin answers 403; allowed Origin gets CORS', async () => {
    const { port } = await start();
    expect((await send(port, { path: '/healthz', headers: { host: 'evil.test' } })).status).toBe(403);
    expect(
      (await send(port, { path: '/healthz', headers: { host: 'localhost', origin: 'https://evil.test' } })).status
    ).toBe(403);
    const ok = await send(port, {
      path: '/healthz',
      headers: { host: 'localhost', origin: 'https://app.example.test' }
    });
    expect(ok.status).toBe(200);
    expect(ok.headers['access-control-allow-origin']).toBe('https://app.example.test');
  });

  test('Host "a b" is answered with an error status and the next /healthz succeeds', async () => {
    const { port } = await start();
    const bad = await send(port, { path: '/healthz', headers: { host: 'a b' } });
    expect(bad.status).toBeGreaterThanOrEqual(400);
    const good = await send(port, { path: '/healthz', headers: { host: 'localhost' } });
    expect(good.status).toBe(200);
  });

  test('missing token is 401; unknown route is 404', async () => {
    const { port } = await start();
    expect((await send(port, { path: '/sse', headers: { host: 'localhost' } })).status).toBe(401);
    expect((await send(port, { path: '/nope', headers: auth })).status).toBe(404);
  });

  test('connect() rejection answers 500 without leaking the message, and serving continues', async () => {
    const { port, errors } = await start();
    const r = await send(port, { path: '/sse', headers: auth });
    expect(r.status).toBe(500);
    expect(r.text).not.toContain('secret');
    expect(errors).toEqual(['Error']);
    expect((await send(port, { path: '/healthz', headers: { host: 'localhost' } })).status).toBe(200);
  });

  test('invalid JSON gets a fixed 400 text/plain that does not echo the body', async () => {
    const { port, posted } = await start();
    const r = await send(port, {
      method: 'POST',
      path: '/mcp?sessionId=ok',
      headers: { ...auth, 'content-type': 'application/json' },
      body: '{"canary": <script>alert(1)</script>'
    });
    expect(r.status).toBe(400);
    expect(r.text).toBe('Bad Request');
    expect(String(r.headers['content-type'])).toContain('text/plain');
    expect(posted).toHaveLength(0);
  });

  test('valid JSON that is not a JSON-RPC message is rejected without echo; a valid message is forwarded', async () => {
    const { port, posted } = await start();
    const headers = { ...auth, 'content-type': 'application/json' };
    const bad = await send(port, { method: 'POST', path: '/mcp?sessionId=ok', headers, body: '{"canary":1}' });
    expect(bad.status).toBe(400);
    expect(bad.text).toBe('Bad Request');
    const good = await send(port, {
      method: 'POST',
      path: '/mcp?sessionId=ok',
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })
    });
    expect(good.status).toBe(202);
    expect(posted).toHaveLength(1);
    const noSession = await send(port, { method: 'POST', path: '/mcp?sessionId=zz', headers, body: '{}' });
    expect(noSession.status).toBe(400);
  });
});

describe('installUnhandledRejectionHandler', () => {
  test('reports the error class only and can be disposed', () => {
    const seen: string[] = [];
    const dispose = installUnhandledRejectionHandler((c) => seen.push(c));
    process.emit('unhandledRejection', new RangeError('detail'), Promise.resolve());
    dispose();
    expect(seen).toEqual(['RangeError']);
  });
});
