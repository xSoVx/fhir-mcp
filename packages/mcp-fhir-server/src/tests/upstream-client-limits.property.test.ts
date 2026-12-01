import { describe, test, expect, beforeAll, afterAll, beforeEach } from '@jest/globals';
import fc from 'fast-check';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createUpstreamClient, MAX_UPSTREAM_BODY_BYTES } from '../providers/http-client.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 17: Providers never follow a redirect or buffer past the configured cap.
 *
 * **Validates: Requirements 12.1, 12.2**
 *
 * Two loopback stub servers act as the configured upstream (origin A) and a
 * foreign origin (origin B). No identifiers, phone-shaped or credential-shaped
 * values are used; the bearer token is an obvious placeholder.
 */

type Plan =
  | { kind: 'redirect'; status: number; target: 'same' | 'cross'; segment: string }
  | { kind: 'body'; size: number };

let originA: http.Server;
let originB: http.Server;
let baseA = '';
let baseB = '';
let hitsA = 0;
let hitsB = 0;
let plan: Plan = { kind: 'body', size: 0 };

/** JSON string literal of exactly `size` bytes (size >= 2). */
function bodyOfSize(size: number): string {
  return '"' + 'a'.repeat(Math.max(0, size - 2)) + '"';
}

function listen(server: http.Server): Promise<string> {
  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => {
      resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    });
  });
}

beforeAll(async () => {
  originB = http.createServer((_req, res) => {
    hitsB++;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  baseB = await listen(originB);

  originA = http.createServer((_req, res) => {
    hitsA++;
    if (plan.kind === 'redirect') {
      const location = plan.target === 'same' ? `/${plan.segment}` : `${baseB}/${plan.segment}`;
      res.writeHead(plan.status, { Location: location });
      res.end();
      return;
    }
    const payload = bodyOfSize(plan.size);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(payload);
  });
  baseA = await listen(originA);
});

afterAll(async () => {
  originA.closeAllConnections?.();
  originB.closeAllConnections?.();
  await Promise.all([
    new Promise(r => originA.close(() => r(undefined))),
    new Promise(r => originB.close(() => r(undefined)))
  ]);
});

beforeEach(() => {
  hitsA = 0;
  hitsB = 0;
});

describe('Property 17: upstream client redirect and body-size limits', () => {
  test('never follows a redirect to any origin', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom(301, 302, 303, 307, 308),
        fc.constantFrom<'same' | 'cross'>('same', 'cross'),
        fc.stringMatching(/^[a-z]{1,12}$/),
        async (status, target, segment) => {
          hitsA = 0;
          hitsB = 0;
          plan = { kind: 'redirect', status, target, segment };
          const client = createUpstreamClient(baseA, 'placeholder-token');

          await expect(client.get('/start')).rejects.toMatchObject({ name: 'UpstreamRedirectError' });

          expect(hitsB).toBe(0); // never contacted a foreign origin
          expect(hitsA).toBe(1); // never re-requested the same origin either
        }
      ),
      { numRuns: 30 }
    );
  });

  test('never retains a body larger than the configured cap', async () => {
    const cap = MAX_UPSTREAM_BODY_BYTES;
    expect(cap).toBeLessThanOrEqual(5 * 1024 * 1024);

    await fc.assert(
      fc.asyncProperty(
        fc.oneof(
          fc.integer({ min: 2, max: 4096 }),
          fc.integer({ min: cap - 64, max: cap }),
          fc.integer({ min: cap + 1, max: cap + 64 * 1024 })
        ),
        async size => {
          plan = { kind: 'body', size };
          const client = createUpstreamClient(baseA);

          if (size <= cap) {
            const res = await client.get('/body');
            expect(typeof res.data).toBe('string');
            expect((res.data as string).length).toBeLessThanOrEqual(cap);
          } else {
            await expect(client.get('/body')).rejects.toMatchObject({ name: 'UpstreamTooLargeError' });
          }
        }
      ),
      { numRuns: 15 }
    );
  }, 60_000);

  test('configured limits are at most 5 MiB and redirects are disabled', () => {
    const client = createUpstreamClient(baseA);
    expect(client.defaults.maxRedirects).toBe(0);
    expect(client.defaults.maxContentLength).toBeLessThanOrEqual(5 * 1024 * 1024);
    expect(client.defaults.maxBodyLength).toBeLessThanOrEqual(5 * 1024 * 1024);
  });
});
