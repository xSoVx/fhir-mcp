/**
 * Failure and alternate-transport paths of the real `src/http.ts` entry point
 * (task 6.5): an MCP connect failure while opening an SSE session, and the
 * stdio start-up path.
 *
 * Tokens are generated at runtime and are never literals.
 *
 * Requirements: 9.3, 5.4, 5.15.
 */
import { describe, test, expect, jest, afterEach } from '@jest/globals';
import {
  boot,
  bootListening,
  json,
  newToken,
  onCleanup,
  openSse,
  rpc,
  runCleanups,
  send,
  waitFor
} from './http-test-harness.js';

jest.setTimeout(45000);

afterEach(runCleanups);

describe('http.ts faults', () => {
  test('a failed MCP connect does not leave a half-open session, is reported by class only, and the server keeps serving', async () => {
    const token = newToken();
    const auth = { Authorization: `Bearer ${token}` };
    const s = await bootListening({ AUTH_TOKEN: token, MAX_SESSIONS_PER_PRINCIPAL: '1' });

    // `http.ts` and this file share one module registry after the harness reset, so
    // this is the very `Server` class `http.ts` instantiates. Fail connect() once.
    const { Server } = await import('@modelcontextprotocol/sdk/server/index.js');
    const secret = 'zz-test-connect-detail-zz';
    const spy = jest.spyOn(Server.prototype, 'connect').mockRejectedValueOnce(new RangeError(secret));
    onCleanup(() => spy.mockRestore());

    const failed = await send(s.port, 'GET', '/sse', auth);
    expect(failed.status).toBeGreaterThanOrEqual(500);
    expect(failed.body).not.toContain(secret);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(s.stderr()).toContain('http.request error: ');
    expect(s.stderr()).not.toContain(secret);

    // The per-principal cap is 1: if the failed session were still registered this would be a 503.
    const sse = await openSse(s.port, auth);
    onCleanup(() => sse.close());
    expect(sse.status).toBe(200);
    await waitFor(() => sse.endpoint() !== undefined);
    expect((await send(s.port, 'POST', sse.endpoint()!, { ...json, ...auth }, rpc(1, 'ping'))).status).toBe(202);
  });

  test('stdio mode starts without opening an HTTP listener', async () => {
    const started: string[] = [];
    const s = await boot({
      MCP_TRANSPORT: undefined,
      FHIR_BASE_URL: 'http://127.0.0.1:9',
      TERMINOLOGY_BASE_URL: 'http://127.0.0.1:9'
    }, {
      // Stands in for the process's stdin/stdout pipes, which a test runner cannot own.
      mocks: () => {
        jest.unstable_mockModule('@modelcontextprotocol/sdk/server/stdio.js', () => ({
          StdioServerTransport: class {
            onclose?: () => void;
            onerror?: (e: Error) => void;
            onmessage?: (m: unknown) => void;
            async start(): Promise<void> {
              started.push('start');
            }
            async send(): Promise<void> {
              /* no peer */
            }
            async close(): Promise<void> {
              /* nothing to release */
            }
          }
        }));
      }
    });
    await waitFor(() => started.length > 0);
    await waitFor(() => s.stderr().includes('STDIO mode'));
    expect(s.servers).toHaveLength(0);
    expect(s.exitCodes).toEqual([]);
    expect(s.stderr()).toContain('PHI Protection Mode');
    expect(s.stderr()).toContain('Audit Logging');
  });
});
