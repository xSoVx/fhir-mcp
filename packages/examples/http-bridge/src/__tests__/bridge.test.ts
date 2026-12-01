import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'net';
import type { Server } from 'http';

import { loadConfig, ConfigError, BridgeConfig } from '../config.js';
import { createApp, McpRequester } from '../app.js';
import { HttpMcpBridge, buildChildEnv } from '../mcp-bridge.js';

// Synthetic, test-only credential. Not a real secret.
const TOKEN = 'unit-test-only-'.concat('a'.repeat(24));
const ORIGIN = 'https://app.example.org';

function config(overrides: Partial<BridgeConfig> = {}): BridgeConfig {
  return {
    authTokens: [TOKEN],
    host: '127.0.0.1',
    port: 0,
    allowedOrigins: [ORIGIN],
    trustProxy: false,
    isProduction: true,
    requireHttps: false,
    serverPath: 'unused',
    ...overrides
  };
}

interface Call { method: string; params: unknown }

class FakeBridge implements McpRequester {
  calls: Call[] = [];
  fail = false;
  async sendRequest(method: string, params?: unknown): Promise<unknown> {
    this.calls.push({ method, params });
    if (this.fail) throw new Error('boom: internal detail\n    at secret/path.js:1:1');
    return { ok: true };
  }
}

async function withApp<T>(
  cfg: BridgeConfig,
  bridge: McpRequester,
  fn: (base: string) => Promise<T>
): Promise<T> {
  const app = createApp(cfg, bridge, { progressiveDelay: false });
  const server: Server = await new Promise(resolve => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  try {
    return await fn(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  } finally {
    server.close();
    server.closeAllConnections();
  }
}

const post = (base: string, path: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body)
  });

const bearer = { Authorization: `Bearer ${TOKEN}` };

// ---- configuration -------------------------------------------------------

test('startup config: missing or short token is rejected', () => {
  assert.throws(() => loadConfig({}), ConfigError);
  assert.throws(() => loadConfig({ BRIDGE_AUTH_TOKEN: 'short' }), ConfigError);
});

test('startup config: defaults are safe', () => {
  const cfg = loadConfig({ BRIDGE_AUTH_TOKEN: TOKEN });
  assert.equal(cfg.host, '127.0.0.1');
  assert.equal(cfg.isProduction, true, 'unset NODE_ENV is production');
  assert.equal(cfg.requireHttps, true);
  assert.deepEqual(cfg.allowedOrigins, []);
  assert.equal(cfg.trustProxy, false);
  assert.equal(loadConfig({ BRIDGE_AUTH_TOKEN: TOKEN, NODE_ENV: 'Development' }).isProduction, true);
  assert.equal(loadConfig({ BRIDGE_AUTH_TOKEN: TOKEN, NODE_ENV: 'development' }).isProduction, false);
});

test('startup config: wildcard origin and unnamed proxy trust are rejected', () => {
  assert.throws(() => loadConfig({ BRIDGE_AUTH_TOKEN: TOKEN, ALLOWED_ORIGINS: '*' }), ConfigError);
  assert.throws(() => loadConfig({ BRIDGE_AUTH_TOKEN: TOKEN, TRUST_PROXY: 'true' }), ConfigError);
  assert.throws(() => loadConfig({ BRIDGE_AUTH_TOKEN: TOKEN, TRUST_PROXY: '1' }), ConfigError);
  assert.deepEqual(loadConfig({ BRIDGE_AUTH_TOKEN: TOKEN, TRUST_PROXY: 'loopback, 10.0.0.0/8' }).trustProxy, [
    'loopback',
    '10.0.0.0/8'
  ]);
});

// ---- authentication ------------------------------------------------------

test('only /health is reachable without credentials', async () => {
  const bridge = new FakeBridge();
  await withApp(config(), bridge, async base => {
    assert.equal((await fetch(`${base}/health`)).status, 200);
    assert.equal((await fetch(`${base}/tools`)).status, 401);
    assert.equal((await post(base, '/fhir/search', { resourceType: 'Patient' })).status, 401);
    assert.equal((await post(base, '/fhir/search', { resourceType: 'Patient' }, { Authorization: 'Bearer wrong' })).status, 401);
    assert.equal((await fetch(`${base}/nope`)).status, 401);
  });
  assert.equal(bridge.calls.length, 0);
});

test('bearer token and X-API-Key are both accepted and the Server argument shape is forwarded', async () => {
  const bridge = new FakeBridge();
  await withApp(config(), bridge, async base => {
    const body = { resourceType: 'Patient', params: { family: 'Example' }, count: 5 };
    assert.equal((await post(base, '/fhir/search', body, bearer)).status, 200);
    assert.equal((await post(base, '/fhir/search', body, { 'X-API-Key': TOKEN })).status, 200);
  });
  assert.deepEqual(bridge.calls[0], {
    method: 'tools/call',
    params: { name: 'fhir.search', arguments: { resourceType: 'Patient', params: { family: 'Example' }, count: 5 } }
  });
  assert.equal(bridge.calls.length, 2);
});

// ---- routes, errors ------------------------------------------------------

test('generic /tools/:toolName route is removed', async () => {
  const bridge = new FakeBridge();
  await withApp(config(), bridge, async base => {
    assert.equal((await post(base, '/tools/fhir.create', { x: 1 }, bearer)).status, 404);
  });
  assert.equal(bridge.calls.length, 0);
});

test('errors carry no stack, no originalUrl and no internal message in production', async () => {
  const bridge = new FakeBridge();
  bridge.fail = true;
  await withApp(config(), bridge, async base => {
    const res = await post(base, '/fhir/read', { resourceType: 'Patient', id: 'abc' }, bearer);
    assert.equal(res.status, 500);
    const text = await res.text();
    assert.ok(!text.includes('stack'));
    assert.ok(!text.includes('secret/path'));
    assert.ok(!text.includes('boom'));

    const notFound = await fetch(`${base}/missing?token=probe`, { headers: bearer });
    assert.equal(notFound.status, 404);
    const nf = await notFound.text();
    assert.ok(!nf.includes('missing') && !nf.includes('probe'));

    const malformed = await fetch(`${base}/fhir/read`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...bearer },
      body: '{"a":'
    });
    assert.equal(malformed.status, 400);
    assert.ok(!(await malformed.text()).includes('stack'));
  });
});

test('explicit development shows the message but still never a stack', async () => {
  const bridge = new FakeBridge();
  bridge.fail = true;
  await withApp(config({ isProduction: false }), bridge, async base => {
    const text = await (await post(base, '/fhir/read', { resourceType: 'Patient', id: 'abc' }, bearer)).text();
    assert.ok(text.includes('boom'));
    assert.ok(!text.includes('"stack"'));
  });
});

test('validation errors list field names only', async () => {
  const bridge = new FakeBridge();
  await withApp(config(), bridge, async base => {
    const res = await post(base, '/fhir/read', { resourceType: 'Patient', id: 'bad id with spaces!' }, bearer);
    assert.equal(res.status, 400);
    const json = (await res.json()) as { details: Array<Record<string, unknown>> };
    assert.deepEqual(json.details, [{ field: 'id' }]);
  });
});

// ---- CORS ----------------------------------------------------------------

test('CORS allows only configured origins and never falls back to a wildcard', async () => {
  const bridge = new FakeBridge();
  await withApp(config(), bridge, async base => {
    const allowed = await fetch(`${base}/health`, { headers: { Origin: ORIGIN } });
    assert.equal(allowed.headers.get('access-control-allow-origin'), ORIGIN);
    const denied = await fetch(`${base}/health`, { headers: { Origin: 'https://evil.example.net' } });
    assert.equal(denied.headers.get('access-control-allow-origin'), null);
  });
  await withApp(config({ allowedOrigins: [] }), bridge, async base => {
    const res = await fetch(`${base}/health`, { headers: { Origin: ORIGIN } });
    assert.equal(res.headers.get('access-control-allow-origin'), null);
  });
});

// ---- HTTPS ---------------------------------------------------------------

test('REQUIRE_HTTPS refuses plain HTTP and ignores a forged X-Forwarded-Proto', async () => {
  const bridge = new FakeBridge();
  await withApp(config({ requireHttps: true }), bridge, async base => {
    assert.equal((await fetch(`${base}/health`)).status, 200);
    assert.equal((await fetch(`${base}/tools`, { headers: bearer })).status, 426);
    assert.equal((await fetch(`${base}/tools`, { headers: { ...bearer, 'X-Forwarded-Proto': 'https' } })).status, 426);
  });
  assert.equal(bridge.calls.length, 0);
});

test('X-Forwarded-Proto is honoured only when trust proxy names the proxy', async () => {
  const bridge = new FakeBridge();
  await withApp(config({ requireHttps: true, trustProxy: ['loopback'] }), bridge, async base => {
    assert.equal((await fetch(`${base}/tools`, { headers: { ...bearer, 'X-Forwarded-Proto': 'https' } })).status, 200);
  });
});

// ---- rate limiting -------------------------------------------------------

test('120 calls with a different X-API-Key each are limited by socket address', async () => {
  const bridge = new FakeBridge();
  await withApp(config(), bridge, async base => {
    const statuses: number[] = [];
    for (let i = 0; i < 120; i++) {
      statuses.push((await fetch(`${base}/tools`, { headers: { 'X-API-Key': `rotating-key-${i}` } })).status);
    }
    assert.ok(statuses.includes(429), 'rotating the header must not mint fresh buckets');
    assert.equal(statuses[statuses.length - 1], 429);
  });
  assert.equal(bridge.calls.length, 0);
});

test('each route has its own limiter store', async () => {
  const bridge = new FakeBridge();
  await withApp(config(), bridge, async base => {
    const read = { resourceType: 'Patient', id: 'abc' };
    let last = 0;
    for (let i = 0; i < 51; i++) last = (await post(base, '/fhir/read', read, bearer)).status;
    assert.equal(last, 429, '/fhir/read exhausted its own budget');
    const other = await post(base, '/terminology/lookup', { system: 'http://loinc.org', code: '1234-5' }, bearer);
    assert.equal(other.status, 200, 'another route is unaffected');
  });
});

// ---- child environment ---------------------------------------------------

test('service principal is stripped unless the caller is authenticated; BRIDGE_* never forwarded', () => {
  const parent = {
    MCP_SERVICE_PRINCIPAL_ID: 'svc-example',
    MCP_SERVICE_PRINCIPAL_SCOPES: 'read',
    BRIDGE_AUTH_TOKEN: TOKEN,
    PHI_MODE: 'trusted',
    PHI_TRUSTED_MODE_ACK: 'true',
    FHIR_BASE_URL: 'https://fhir.example.org'
  };
  const anonymous = buildChildEnv(parent, false);
  assert.equal(anonymous.MCP_SERVICE_PRINCIPAL_ID, undefined);
  assert.equal(anonymous.MCP_SERVICE_PRINCIPAL_SCOPES, undefined);

  const authenticated = buildChildEnv(parent, true);
  assert.equal(authenticated.MCP_SERVICE_PRINCIPAL_ID, 'svc-example');
  for (const env of [anonymous, authenticated]) {
    assert.equal(env.BRIDGE_AUTH_TOKEN, undefined);
    assert.equal(env.PHI_MODE, 'safe');
    assert.equal(env.PHI_TRUSTED_MODE_ACK, undefined);
    assert.equal(env.FHIR_BASE_URL, 'https://fhir.example.org');
  }
});

// ---- child process lifecycle --------------------------------------------

// Minimal stdio JSON-RPC server: counts `initialize` calls, exits on the `die` tool.
const FAKE_SERVER = `
let inits = 0, buf = '';
process.stdin.on('data', d => {
  buf += d; const lines = buf.split('\\n'); buf = lines.pop();
  for (const l of lines) {
    if (!l.trim()) continue;
    const m = JSON.parse(l);
    if (m.method === 'initialize') { inits++; reply(m.id, { protocolVersion: 'x' }); }
    else if (m.method === 'tools/call') {
      if (m.params.name === 'die') process.exit(1);
      reply(m.id, { inits });
    }
  }
});
function reply(id, result) { process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\\n'); }
`;

test('bridge initializes once per child, fails pending requests on exit and restarts with back-off', async () => {
  const bridge = new HttpMcpBridge({
    serverPath: 'unused',
    command: process.execPath,
    args: ['-e', FAKE_SERVER],
    env: { ...process.env },
    minBackoffMs: 20,
    maxBackoffMs: 100,
    requestTimeoutMs: 5000
  });
  try {
    await bridge.start();
    assert.deepEqual(await bridge.sendRequest('tools/call', { name: 'echo' }), { inits: 1 });
    assert.deepEqual(await bridge.sendRequest('tools/call', { name: 'echo' }), { inits: 1 });

    await assert.rejects(bridge.sendRequest('tools/call', { name: 'die' }), /exited/);

    let result: unknown;
    for (let i = 0; i < 100 && result === undefined; i++) {
      try {
        result = await bridge.sendRequest('tools/call', { name: 'echo' });
      } catch {
        await new Promise(r => setTimeout(r, 30));
      }
    }
    assert.deepEqual(result, { inits: 1 }, 'a restarted child is initialized exactly once');
  } finally {
    bridge.stop();
  }
});
