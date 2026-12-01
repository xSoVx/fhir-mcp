import { describe, test, expect, beforeAll, afterAll } from '@jest/globals';
import fc from 'fast-check';
import { createServer, request as httpRequest, Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createRequestHandler } from '../http-listener.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 10: Malformed request bodies never echo into the response.
 *
 * **Validates: Requirements 5.12**
 *
 * All bodies are generated; no identifiers, phone-shaped or credential-shaped
 * values are used.
 */

const FIXED_MESSAGE = 'Bad Request';
const WINDOW = 8;

function substrings(text: string, length: number): string[] {
  const out: string[] = [];
  for (let i = 0; i + length <= text.length; i++) {
    out.push(text.slice(i, i + length));
  }
  return out;
}

const FIXED_WINDOWS = substrings(FIXED_MESSAGE, WINDOW);

function failsJsonParse(text: string): boolean {
  try {
    JSON.parse(text);
    return false;
  } catch {
    return true;
  }
}

/** The fixed answer legitimately contains these; they would prove nothing. */
function overlapsFixedMessage(text: string): boolean {
  return FIXED_WINDOWS.some((w) => text.includes(w));
}

// Hostile fragments mixed into arbitrary text.
const fragment = fc.constantFrom(
  '{', '}', '[', ']', '"', "'", ',', ':', '\\', '</script>', '<img src=x>', '\u0000', '\n', '{"a":',
  '{"jsonrpc":"2.0",', 'undefined', 'NaN', '\ufeff'
);

const textBody = fc.oneof(
  fc.string({ minLength: WINDOW, maxLength: 200 }),
  fc.fullUnicodeString({ minLength: WINDOW, maxLength: 200 }),
  fc
    .array(fc.oneof(fragment, fc.string({ minLength: 1, maxLength: 12 })), { minLength: 2, maxLength: 12 })
    .map((parts) => parts.join(''))
);

const bytesBody = fc
  .uint8Array({ minLength: WINDOW, maxLength: 200 })
  .map((bytes) => Buffer.from(bytes));

const malformedBody: fc.Arbitrary<Buffer> = fc
  .oneof(textBody.map((s) => Buffer.from(s, 'utf8')), bytesBody)
  .filter((buf) => {
    const decoded = buf.toString('utf8');
    return failsJsonParse(decoded) && !overlapsFixedMessage(decoded);
  });

describe('Property 10: malformed request bodies never echo into the response', () => {
  let server: Server;
  let port: number;
  const errorClasses: string[] = [];
  let delivered = 0;

  beforeAll(async () => {
    const handler = createRequestHandler({
      config: { allowedHosts: ['localhost', '127.0.0.1'], allowedOrigins: [] },
      authenticate: () => ({ allowed: true }),
      openSseSession: async () => undefined,
      getSession: (id) =>
        id === 'ok'
          ? {
              handlePostMessage: async (_req, res) => {
                delivered++;
                res.writeHead(202).end('Accepted');
              }
            }
          : undefined,
      runAsPrincipal: (_p, fn) => fn(),
      onError: (c) => void errorClasses.push(c)
    });
    server = createServer((req, res) => void handler(req, res));
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
  });

  function post(body: Buffer): Promise<{ status: number; headers: Record<string, unknown>; text: string }> {
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port,
          method: 'POST',
          path: '/mcp?sessionId=ok',
          headers: { host: 'localhost', 'content-type': 'application/json', 'content-length': body.length }
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () =>
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              text: Buffer.concat(chunks).toString('utf8')
            })
          );
        }
      );
      req.on('error', reject);
      req.end(body);
    });
  }

  test('response is exactly the fixed message and contains no 8+ char slice of the body', async () => {
    await fc.assert(
      fc.asyncProperty(malformedBody, async (body) => {
        const res = await post(body);

        expect(res.status).toBe(400);
        expect(res.text).toBe(FIXED_MESSAGE);

        const decoded = body.toString('utf8');
        const echoed = substrings(decoded, WINDOW).some((w) => res.text.includes(w));
        expect(echoed).toBe(false);

        // Headers must not carry the body either.
        const headerText = JSON.stringify(res.headers);
        expect(substrings(decoded, WINDOW).some((w) => headerText.includes(JSON.stringify(w).slice(1, -1)))).toBe(
          false
        );
      }),
      { numRuns: 100 }
    );
    // Malformed bodies never reach the SDK transport.
    expect(delivered).toBe(0);
  });

  test('example: unparseable JSON text gets the fixed answer', async () => {
    const res = await post(Buffer.from('{"method": tools/list, trailing garbage here'));
    expect(res.status).toBe(400);
    expect(res.text).toBe(FIXED_MESSAGE);
  });
});
