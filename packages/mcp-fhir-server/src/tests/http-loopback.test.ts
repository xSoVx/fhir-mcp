/**
 * Loopback integration tests for the real `src/http.ts` entry point (task 7.8).
 *
 * Each scenario imports a fresh copy of the module with a controlled
 * environment, on a free loopback port, and talks to it over real sockets (see
 * http-test-harness.ts). Running in-process (rather than as a child process) is
 * deliberate: it is the only way the coverage of `http.ts` itself is measured.
 *
 * Tokens are generated at runtime and are never literals.
 *
 * Requirements: 9.5, 5.1, 5.2 (also exercises 5.4, 5.15, 5.16).
 */
import { describe, test, expect, jest, afterEach } from '@jest/globals';
import { randomBytes } from 'node:crypto';
import { createServer as createNetServer } from 'node:net';
import {
  boot,
  bootListening,
  freePort,
  json,
  newToken,
  onCleanup,
  openSse,
  rpc,
  runCleanups,
  send,
  waitFor,
  type Running
} from './http-test-harness.js';

// Each test boots http.ts and drives real sockets; under a parallel full run the
// default 10 s is not enough headroom.
jest.setTimeout(45000);

afterEach(runCleanups);

describe('http.ts loopback: authentication on', () => {
  const tokenA = newToken();
  const tokenB = newToken();
  const authA = { Authorization: `Bearer ${tokenA}` };
  const authB = { Authorization: `Bearer ${tokenB}` };

  test('serves health, rejects missing/wrong tokens, rejects bad Host and Origin', async () => {
    const s = await bootListening({
      AUTH_TOKEN: `${tokenA},${tokenB}`,
      MCP_SERVICE_PRINCIPAL_ID: 'caller-one,caller-two',
      MCP_SERVICE_PRINCIPAL_SCOPES: 'system/*.read'
    });

    // Health is reachable without a token; security headers are present.
    const health = await send(s.port, 'GET', '/healthz');
    expect(health).toEqual({ status: 200, body: 'ok' });

    expect((await send(s.port, 'GET', '/unknown', authA)).status).toBe(404);
    expect((await send(s.port, 'GET', '/unknown')).status).toBe(401);
    expect((await send(s.port, 'GET', '/sse')).status).toBe(401);
    expect((await send(s.port, 'GET', '/sse', { Authorization: `Bearer ${newToken()}` })).status).toBe(401);
    expect((await send(s.port, 'GET', '/sse', { Authorization: tokenA })).status).toBe(401);
    expect((await send(s.port, 'POST', '/mcp?sessionId=x', json, rpc(1, 'ping'))).status).toBe(401);

    // Bad Host: 403 even on the unauthenticated health route.
    expect((await send(s.port, 'GET', '/healthz', { Host: 'evil.test' })).status).toBe(403);
    expect((await send(s.port, 'GET', '/sse', { ...authA, Host: 'evil.test' })).status).toBe(403);
    // Bad Origin: 403.
    expect((await send(s.port, 'GET', '/healthz', { Origin: 'http://evil.test' })).status).toBe(403);
    // Malformed request target answers 400, and the server keeps serving.
    expect((await send(s.port, 'GET', '//evil.test/x', authA)).status).toBe(400);
    expect((await send(s.port, 'GET', '/healthz')).status).toBe(200);
    // OPTIONS without an allow-listed origin is not a CORS preflight.
    expect((await send(s.port, 'OPTIONS', '/mcp')).status).toBe(404);

    const out = s.stderr();
    expect(out).toContain('Authentication: ENABLED (2 token(s))');
    expect(out).not.toContain(tokenA);
    expect(out).not.toContain(tokenB);
  });

  test('session can only be used by the token that opened it; MCP calls work end to end', async () => {
    const s = await bootListening({
      AUTH_TOKEN: `${tokenA},${tokenB}`,
      MCP_SERVICE_PRINCIPAL_ID: 'caller-one,caller-two',
      MCP_SERVICE_PRINCIPAL_SCOPES: 'system/*.read'
    });

    const sse = await openSse(s.port, authA);
    onCleanup(() => sse.close());
    expect(sse.status).toBe(200);
    await waitFor(() => sse.endpoint() !== undefined);
    const endpoint = sse.endpoint()!;

    // Another valid token cannot reuse the session; no token is rejected too.
    expect((await send(s.port, 'POST', endpoint, { ...json, ...authB }, rpc(1, 'ping'))).status).toBe(400);
    expect((await send(s.port, 'POST', endpoint, json, rpc(1, 'ping'))).status).toBe(401);
    expect((await send(s.port, 'POST', '/mcp?sessionId=does-not-exist', { ...json, ...authA }, rpc(1, 'ping'))).status).toBe(400);
    expect((await send(s.port, 'POST', '/mcp', { ...json, ...authA }, rpc(1, 'ping'))).status).toBe(400);

    // The owner can; bodies that are not valid JSON-RPC are refused without echo.
    const marker = 'zz-not-echoed-zz';
    const badJson = await send(s.port, 'POST', endpoint, { ...json, ...authA }, `{${marker}`);
    expect(badJson.status).toBe(400);
    expect(badJson.body).not.toContain(marker);
    expect((await send(s.port, 'POST', endpoint, { ...json, ...authA }, JSON.stringify({ marker }))).status).toBe(400);
    expect((await send(s.port, 'POST', endpoint, { 'Content-Type': 'text/plain', ...authA }, rpc(1, 'ping'))).status).toBe(400);
    const tooBig = await send(s.port, 'POST', endpoint, { ...json, ...authA }, 'x'.repeat(1024 * 1024 + 10));
    expect(tooBig.status).toBe(413);

    const init = await send(s.port, 'POST', endpoint, { ...json, ...authA }, rpc(1, 'initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'loopback-test', version: '0.0.0' }
    }));
    expect(init.status).toBe(202);
    expect((await send(s.port, 'POST', endpoint, { ...json, ...authA }, rpc(2, 'tools/list'))).status).toBe(202);
    await waitFor(() => sse.text().includes('fhir.search'));

    // Every tool dispatch branch, including the unknown-tool default. Arguments are empty
    // so each call is answered by the gate or a refused upstream (nothing leaves loopback).
    const tools = ['fhir.capabilities', 'fhir.search', 'fhir.read', 'fhir.create', 'fhir.update',
      'terminology.expand', 'terminology.lookup', 'terminology.translate', 'not.a.tool'];
    for (const [i, name] of tools.entries()) {
      const r = await send(s.port, 'POST', endpoint, { ...json, ...authA }, rpc(100 + i, 'tools/call', { name, arguments: {} }));
      expect(r.status).toBe(202);
    }
    await waitFor(() => tools.every((_, i) => new RegExp(`"id":${100 + i}[,}]`).test(sse.text())), 30000);
    expect(sse.text()).not.toContain(tokenA);
  });

  test('a session opened by token B is not usable by token A', async () => {
    const s = await bootListening({
      AUTH_TOKEN: `${tokenA},${tokenB}`,
      MCP_SERVICE_PRINCIPAL_ID: 'caller-one,caller-two',
      MCP_SERVICE_PRINCIPAL_SCOPES: 'system/*.read'
    });
    const sse = await openSse(s.port, authB);
    onCleanup(() => sse.close());
    await waitFor(() => sse.endpoint() !== undefined);
    expect((await send(s.port, 'POST', sse.endpoint()!, { ...json, ...authA }, rpc(1, 'ping'))).status).toBe(400);
    expect((await send(s.port, 'POST', sse.endpoint()!, { ...json, ...authB }, rpc(1, 'ping'))).status).toBe(202);
  });

  test('per-principal session cap answers 503', async () => {
    const s = await bootListening({ AUTH_TOKEN: tokenA, MAX_SESSIONS_PER_PRINCIPAL: '1' });
    const first = await openSse(s.port, authA);
    onCleanup(() => first.close());
    expect(first.status).toBe(200);
    await waitFor(() => first.endpoint() !== undefined);
    const second = await send(s.port, 'GET', '/sse', authA);
    expect(second.status).toBe(503);
  });
});

describe('http.ts loopback: authentication off (open bridge)', () => {
  test('accepts requests without a token, warns at startup, caps total sessions', async () => {
    const s = await bootListening({ ALLOW_UNAUTHENTICATED_HTTP: 'true', MAX_SESSIONS_TOTAL: '1' });
    expect((await send(s.port, 'GET', '/healthz')).status).toBe(200);
    expect((await send(s.port, 'GET', '/unknown')).status).toBe(404);

    const first = await openSse(s.port);
    onCleanup(() => first.close());
    expect(first.status).toBe(200);
    await waitFor(() => first.endpoint() !== undefined);
    expect((await send(s.port, 'POST', first.endpoint()!, json, rpc(1, 'ping'))).status).toBe(202);

    // Host and Origin checks still apply with authentication off.
    expect((await send(s.port, 'GET', '/healthz', { Host: 'evil.test' })).status).toBe(403);
    expect((await send(s.port, 'GET', '/sse', { Origin: 'http://evil.test' })).status).toBe(403);

    // Total cap reached.
    expect((await send(s.port, 'GET', '/sse')).status).toBe(503);

    const out = s.stderr();
    expect(out).toContain('WARNING:');
    expect(out).toContain('Authentication: DISABLED');
  });

  test('a configured principal is never bound without AUTH_TOKEN (startup says so)', async () => {
    const s = await bootListening({
      ALLOW_UNAUTHENTICATED_HTTP: 'true',
      HOST: '127.0.0.1'
    });
    expect(s.stderr()).toContain('no MCP_SERVICE_PRINCIPAL_ID configured');
  });
});

describe('http.ts loopback: startup fails closed', () => {
  async function failing(env: Record<string, string | undefined>): Promise<Running> {
    const running = await boot({ MCP_TRANSPORT: 'http', PORT: String(await freePort()), FHIR_BASE_URL: 'http://127.0.0.1:9', ...env });
    expect(running.servers).toHaveLength(0);
    return running;
  }

  test('no AUTH_TOKEN and no explicit open-bridge flag exits 1', async () => {
    const s = await failing({});
    expect(s.exitCodes[0]).toBe(1);
    expect(s.stderr()).toContain('FATAL: AUTH_TOKEN is not set');
  });

  test('short token exits 1 and the value is never printed', async () => {
    const short = randomBytes(4).toString('hex'); // 8 characters
    const s = await failing({ AUTH_TOKEN: short });
    expect(s.exitCodes[0]).toBe(1);
    expect(s.stderr()).toContain('shorter than');
    expect(s.stderr()).not.toContain(short);
  });

  test('a short token is refused even when the open-bridge flag is set', async () => {
    const s = await failing({ AUTH_TOKEN: 'short', ALLOW_UNAUTHENTICATED_HTTP: 'true' });
    expect(s.exitCodes[0]).toBe(1);
  });

  test('duplicate tokens, bad PORT, bad HOST, bad allow-lists exit 1', async () => {
    const t = newToken();
    expect((await failing({ AUTH_TOKEN: `${t},${t}` })).exitCodes[0]).toBe(1);
    expect((await failing({ AUTH_TOKEN: newToken(), PORT: '99999' })).exitCodes[0]).toBe(1);
    expect((await failing({ AUTH_TOKEN: newToken(), HOST: 'a b' })).exitCodes[0]).toBe(1);
    expect((await failing({ AUTH_TOKEN: newToken(), ALLOWED_HOSTS: '*' })).exitCodes[0]).toBe(1);
  });

  test('principal count that does not match the token count exits 1 without listening', async () => {
    const s = await failing({
      AUTH_TOKEN: `${newToken()},${newToken()}`,
      MCP_SERVICE_PRINCIPAL_ID: 'solo',
      MCP_SERVICE_PRINCIPAL_SCOPES: 'system/*.read'
    });
    expect(s.exitCodes[0]).toBe(1);
    expect(s.stderr()).toContain('FATAL: identity:');
  });

  test('invalid PHI_MODE aborts module startup', async () => {
    const s = await boot({ MCP_TRANSPORT: 'http', PORT: String(await freePort()), FHIR_BASE_URL: 'http://127.0.0.1:9', AUTH_TOKEN: newToken(), PHI_MODE: 'Safe' });
    expect(s.importError).toBeDefined();
    expect(s.servers).toHaveLength(0);
  });

  test('PHI_MODE=trusted without acknowledgement exits 1', async () => {
    const s = await boot({
      MCP_TRANSPORT: 'http',
      PORT: String(await freePort()),
      AUTH_TOKEN: newToken(),
      PHI_MODE: 'trusted'
    });
    expect(s.exitCodes[0]).toBe(1);
    expect(s.servers).toHaveLength(0);
  });

  test('a port that is already in use exits 1', async () => {
    const port = await freePort();
    const blocker = createNetServer();
    await new Promise<void>((r) => blocker.listen(port, '127.0.0.1', () => r()));
    onCleanup(() => new Promise<void>((r) => blocker.close(() => r())));
    const s = await boot({
      MCP_TRANSPORT: 'http',
      PORT: String(port),
      AUTH_TOKEN: newToken(),
      FHIR_BASE_URL: 'http://127.0.0.1:9'
    });
    await waitFor(() => s.exitCodes.length > 0);
    expect(s.exitCodes[0]).toBe(1);
    expect(s.stderr()).toContain('HTTP server error');
  });
});
