/**
 * Shared harness for the in-process `src/http.ts` suites (http-loopback,
 * http-lifecycle, http-faults).
 *
 * `http.ts` builds the server and starts listening as an import side effect and
 * exports nothing, so each scenario imports a fresh copy of the module with a
 * controlled environment, on a free loopback port, and talks to it over real
 * sockets. `node:http`'s `createServer` is wrapped only to capture the server
 * so it can be closed; `process.exit` is replaced by a recorder so the
 * fail-closed branches can be observed; `setInterval` is wrapped (it still
 * runs the real timer) so a test can run a timer callback on demand instead of
 * waiting for its period.
 *
 * Tokens are generated at runtime and are never literals.
 */
import { jest } from '@jest/globals';
import { randomBytes } from 'node:crypto';
import { createServer as createNetServer } from 'node:net';
import { request as httpRequest } from 'node:http';
import type { Server, ClientRequest } from 'node:http';

const REAL_SET_INTERVAL = globalThis.setInterval;

export const newToken = (): string => randomBytes(24).toString('hex'); // 48 chars

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createNetServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      s.close(() => resolve(port));
    });
  });
}

/** Poll until `check()` holds. The default budget is generous: suites run in parallel workers. */
export async function waitFor(check: () => boolean, ms = 15000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!check()) {
    if (Date.now() > deadline) {
      throw new Error('waitFor timed out');
    }
    await sleep(10);
  }
}

export interface Reply {
  status: number;
  body: string;
}

export function send(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: string,
  host = '127.0.0.1'
): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host, port, method, path, headers }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data }));
    });
    req.on('error', reject);
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

export interface SseClient {
  status: number;
  readonly text: () => string;
  endpoint: () => string | undefined;
  close: () => void;
}

export function openSse(port: number, headers: Record<string, string> = {}): Promise<SseClient> {
  return new Promise((resolve, reject) => {
    let buffer = '';
    const req: ClientRequest = httpRequest({ host: '127.0.0.1', port, method: 'GET', path: '/sse', headers }, (res) => {
      res.setEncoding('utf8');
      res.on('data', (c) => (buffer += c));
      resolve({
        status: res.statusCode ?? 0,
        text: () => buffer,
        endpoint: () => /data: (\/mcp\?sessionId=[^\s]+)/.exec(buffer)?.[1],
        close: () => req.destroy()
      });
    });
    req.on('error', (e) => {
      // destroy() on close surfaces as ECONNRESET; only reject before a response.
      if (buffer === '') {
        reject(e);
      }
    });
    req.end();
  });
}

export const json = { 'Content-Type': 'application/json' };
export const rpc = (id: number, method: string, params: unknown = {}): string =>
  JSON.stringify({ jsonrpc: '2.0', id, method, params });

export interface CapturedInterval {
  fn: () => void;
  ms: number;
}

export interface Running {
  port: number;
  servers: Server[];
  exitCodes: number[];
  /** `setInterval` registrations made while http.ts started. */
  intervals: CapturedInterval[];
  /** `unhandledRejection` listeners added while http.ts started. */
  rejectionHandlers: () => Array<(reason: unknown, promise: Promise<unknown>) => void>;
  stderr: () => string;
  stop: () => Promise<void>;
  importError?: unknown;
}

const cleanups: Array<() => Promise<void> | void> = [];

/** Register something to run (last in, first out) after the current test. */
export function onCleanup(fn: () => Promise<void> | void): void {
  cleanups.push(fn);
}

/** Call from `afterEach` in every suite that uses this harness. */
export async function runCleanups(): Promise<void> {
  while (cleanups.length > 0) {
    await cleanups.pop()!();
  }
}

// Variables that would leak in from the developer shell.
const SHELL_LEAKS = ['AUTH_TOKEN', 'ALLOW_UNAUTHENTICATED_HTTP', 'MCP_SERVICE_PRINCIPAL_ID', 'MCP_SERVICE_PRINCIPAL_SCOPES',
  'PHI_TRUSTED_MODE_ACK', 'HOST', 'ALLOWED_HOSTS', 'ALLOWED_ORIGINS', 'MAX_SESSIONS_TOTAL', 'MAX_SESSIONS_PER_PRINCIPAL',
  'SESSION_IDLE_TIMEOUT_MS'];

export interface BootOptions {
  /** Runs after `jest.resetModules()` and before the import, to register extra module mocks. */
  mocks?: () => void;
}

/**
 * Import a fresh `http.ts` with `env` applied. Resolves with the outcome of the
 * import: `importError` is set when module evaluation itself threw.
 */
export async function boot(env: Record<string, string | undefined>, options: BootOptions = {}): Promise<Running> {
  const saved = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(env)) {
    saved.set(k, process.env[k]);
    if (v === undefined) {
      delete process.env[k];
    } else {
      process.env[k] = v;
    }
  }
  for (const k of SHELL_LEAKS) {
    if (!(k in env)) {
      saved.set(k, process.env[k]);
      delete process.env[k];
    }
  }

  const servers: Server[] = [];
  const exitCodes: number[] = [];
  const intervals: CapturedInterval[] = [];
  const rejectionListenersBefore = new Set(process.listeners('unhandledRejection'));
  const exitSpy = jest.spyOn(process, 'exit').mockImplementation(((code?: number) => {
    exitCodes.push(code ?? 0);
  }) as never);
  const errSpy = jest.spyOn(console, 'error').mockImplementation(() => undefined);
  const intervalSpy = jest.spyOn(globalThis, 'setInterval').mockImplementation(((fn: () => void, ms?: number, ...rest: unknown[]) => {
    intervals.push({ fn, ms: ms ?? 0 });
    return (REAL_SET_INTERVAL as (...a: unknown[]) => ReturnType<typeof setInterval>)(fn, ms, ...rest);
  }) as never);

  jest.resetModules();
  jest.unstable_mockModule('node:http', () => {
    const actual = jest.requireActual<typeof import('node:http')>('node:http');
    return {
      ...actual,
      default: actual,
      createServer: (...args: Parameters<typeof actual.createServer>) => {
        const server = actual.createServer(...args);
        servers.push(server);
        return server;
      }
    };
  });
  options.mocks?.();

  let importError: unknown;
  try {
    await import('../http.js');
  } catch (error) {
    importError = error;
  }
  // runHttp() is async; let its synchronous prefix and any catch handler settle.
  await sleep(30);

  let lastOutput = '';
  let stopped = false;
  const stop = async (): Promise<void> => {
    if (stopped) {
      return;
    }
    stopped = true;
    for (const s of servers) {
      s.closeAllConnections?.();
      await new Promise<void>((r) => s.close(() => r()));
    }
    for (const l of process.listeners('unhandledRejection')) {
      if (!rejectionListenersBefore.has(l)) {
        process.off('unhandledRejection', l);
      }
    }
    exitSpy.mockRestore();
    intervalSpy.mockRestore();
    lastOutput = errSpy.mock.calls.map((c) => c.join(' ')).join('\n');
    errSpy.mockRestore();
    for (const [k, v] of saved) {
      if (v === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = v;
      }
    }
  };
  const running: Running = {
    port: Number(env.PORT),
    servers,
    exitCodes,
    intervals,
    rejectionHandlers: () => process.listeners('unhandledRejection').filter((l) => !rejectionListenersBefore.has(l)) as never,
    stderr: () => (stopped ? lastOutput : errSpy.mock.calls.map((c) => c.join(' ')).join('\n')),
    stop,
    importError
  };
  cleanups.push(stop);
  return running;
}

/**
 * Boot http.ts in HTTP mode on a free port and wait until it is listening.
 * A port can be taken between `freePort()` and `listen()`; when that happens
 * the attempt is discarded and retried on a new port instead of failing the test.
 */
export async function bootListening(env: Record<string, string | undefined>, options: BootOptions = {}): Promise<Running> {
  let last: Running | undefined;
  for (let attempt = 0; attempt < 4; attempt++) {
    const port = await freePort();
    last = await boot({
      MCP_TRANSPORT: 'http',
      PORT: String(port),
      FHIR_BASE_URL: 'http://127.0.0.1:9',
      TERMINOLOGY_BASE_URL: 'http://127.0.0.1:9',
      ...env
    }, options);
    if (last.exitCodes.length > 0 && last.stderr().includes('HTTP server error') && attempt < 3) {
      await last.stop();
      continue;
    }
    break;
  }
  const running = last!;
  if (running.exitCodes.length > 0 || running.servers.length !== 1) {
    throw new Error(`http.ts did not start: exit=${JSON.stringify(running.exitCodes)} servers=${running.servers.length}\n${running.stderr()}`);
  }
  await waitFor(() => running.servers[0].listening);
  return running;
}
