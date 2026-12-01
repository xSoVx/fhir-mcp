/**
 * Lifecycle behaviour of the real `src/http.ts` entry point (task 6.5): the idle
 * sweep, the SSE keep-alive comment, the process-level unhandled-rejection
 * handler and the startup banner for an IPv6 bind address.
 *
 * The two interval callbacks run on a 1 s and a 25 s period. The harness records
 * them as `http.ts` registers them, so each test runs the real callback on
 * demand rather than waiting out the period.
 *
 * Tokens are generated at runtime and are never literals.
 *
 * Requirements: 9.3, 5.15, 5.16.
 */
import { describe, test, expect, jest, afterEach } from '@jest/globals';
import {
  bootListening,
  json,
  newToken,
  onCleanup,
  openSse,
  rpc,
  runCleanups,
  send,
  sleep,
  waitFor
} from './http-test-harness.js';

jest.setTimeout(45000);

afterEach(runCleanups);

const KEEP_ALIVE_PERIOD_MS = 25_000;

describe('http.ts lifecycle', () => {
  const token = newToken();
  const auth = { Authorization: `Bearer ${token}` };

  test('registers a sweep timer and a keep-alive timer; the keep-alive writes a comment to every open stream', async () => {
    const s = await bootListening({ AUTH_TOKEN: token });
    const keepAlive = s.intervals.find((i) => i.ms === KEEP_ALIVE_PERIOD_MS);
    expect(keepAlive).toBeDefined();
    expect(s.intervals.some((i) => i.ms !== KEEP_ALIVE_PERIOD_MS)).toBe(true);

    const sse = await openSse(s.port, auth);
    onCleanup(() => sse.close());
    await waitFor(() => sse.endpoint() !== undefined);
    expect(sse.text()).not.toContain(': keep-alive');

    keepAlive!.fn();
    await waitFor(() => sse.text().includes(': keep-alive'));
  });

  test('keep-alive skips a stream that has already gone away and does not throw', async () => {
    const s = await bootListening({ AUTH_TOKEN: token });
    const keepAlive = s.intervals.find((i) => i.ms === KEEP_ALIVE_PERIOD_MS)!;
    const sse = await openSse(s.port, auth);
    await waitFor(() => sse.endpoint() !== undefined);
    sse.close();
    // The server may not have noticed the close yet; either way the callback must not throw.
    expect(() => keepAlive.fn()).not.toThrow();
    expect(() => keepAlive.fn()).not.toThrow();
  });

  test('the idle sweep closes a session that has been quiet for longer than the timeout', async () => {
    const s = await bootListening({ AUTH_TOKEN: token, SESSION_IDLE_TIMEOUT_MS: '40' });
    const sweep = s.intervals.find((i) => i.ms !== KEEP_ALIVE_PERIOD_MS)!;

    const sse = await openSse(s.port, auth);
    onCleanup(() => sse.close());
    await waitFor(() => sse.endpoint() !== undefined);
    const endpoint = sse.endpoint()!;

    // Fresh: a POST is accepted (and refreshes the idle clock).
    expect((await send(s.port, 'POST', endpoint, { ...json, ...auth }, rpc(1, 'ping'))).status).toBe(202);

    await sleep(120);
    sweep.fn();

    // The session is gone: the same endpoint is no longer routable.
    const after = await send(s.port, 'POST', endpoint, { ...json, ...auth }, rpc(2, 'ping'));
    expect(after.status).toBe(400);
  });

  test('a session that is still active survives the sweep', async () => {
    const s = await bootListening({ AUTH_TOKEN: token, SESSION_IDLE_TIMEOUT_MS: '60000' });
    const sweep = s.intervals.find((i) => i.ms !== KEEP_ALIVE_PERIOD_MS)!;
    const sse = await openSse(s.port, auth);
    onCleanup(() => sse.close());
    await waitFor(() => sse.endpoint() !== undefined);
    sweep.fn();
    expect((await send(s.port, 'POST', sse.endpoint()!, { ...json, ...auth }, rpc(1, 'ping'))).status).toBe(202);
  });

  test('an unhandled rejection is reported by class only and the server keeps serving', async () => {
    const s = await bootListening({ AUTH_TOKEN: token });
    const handlers = s.rejectionHandlers();
    expect(handlers.length).toBeGreaterThan(0);

    const secret = 'zz-test-rejection-detail-zz';
    for (const h of handlers) {
      h(new TypeError(secret), Promise.resolve());
    }
    const out = s.stderr();
    expect(out).toContain('unhandledRejection: ');
    expect(out).not.toContain(secret);
    expect((await send(s.port, 'GET', '/healthz')).status).toBe(200);
  });

  test('an IPv6 bind address is bracketed in the advertised URLs (skipped when the host has no IPv6 loopback)', async () => {
    let s;
    try {
      s = await bootListening({ AUTH_TOKEN: token, HOST: '::1' });
    } catch {
      return; // no IPv6 loopback on this machine
    }
    const out = s.stderr();
    expect(out).toContain('[::1]');
    expect(out).toContain(`:${s.port}/sse`);
  });
});
