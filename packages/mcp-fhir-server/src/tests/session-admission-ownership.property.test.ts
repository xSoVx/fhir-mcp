/**
 * Property 11: Session admission and ownership are enforced for any call sequence.
 *
 * **Validates: Requirements 5.15, 5.16**
 *
 * Random sequences of open / post / close operations from several distinct
 * callers are replayed against (1) `SessionRegistry` directly and (2) a
 * `createRequestHandler` wired to a registry. After every step:
 *   (a) the open-session count never exceeds the total cap, and no caller
 *       holds more than the per-owner cap;
 *   (b) a POST into a session succeeds only for the caller whose token
 *       fingerprint was recorded when the session was opened.
 * A simple reference model predicts every outcome.
 *
 * All values are synthetic placeholders.
 */
import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { Readable } from 'node:stream';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createRequestHandler, type PostTarget } from '../http-listener.js';
import { SessionLimitError, SessionRegistry, fingerprintToken } from '../session-registry.js';

const CALLERS = ['caller-a', 'caller-b', 'caller-c', 'caller-d'] as const;
const SESSION_IDS = ['s0', 's1', 's2', 's3', 's4', 's5', 's6', 's7'] as const;

type Op =
  | { kind: 'open'; caller: number; session: number }
  | { kind: 'post'; caller: number; session: number }
  | { kind: 'close'; session: number };

const callerArb = fc.integer({ min: 0, max: CALLERS.length - 1 });
const sessionArb = fc.integer({ min: 0, max: SESSION_IDS.length - 1 });
const opArb: fc.Arbitrary<Op> = fc.oneof(
  fc.record({ kind: fc.constant('open' as const), caller: callerArb, session: sessionArb }),
  fc.record({ kind: fc.constant('post' as const), caller: callerArb, session: sessionArb }),
  fc.record({ kind: fc.constant('close' as const), session: sessionArb })
);
const capsArb = fc
  .record({ maxTotal: fc.integer({ min: 1, max: 6 }), maxPerOwner: fc.integer({ min: 1, max: 4 }) });

const fp = (caller: number): string => fingerprintToken(CALLERS[caller]);

/** Reference model of the expected registry behaviour. */
class Model {
  readonly open = new Map<string, number>(); // session id -> owner index
  constructor(readonly maxTotal: number, readonly maxPerOwner: number) {}
  ownedBy(caller: number): number {
    let n = 0;
    for (const o of this.open.values()) if (o === caller) n++;
    return n;
  }
  admit(session: string, caller: number): 'ok' | 'duplicate' | 'total' | 'owner' {
    if (this.open.has(session)) return 'duplicate';
    if (this.open.size >= this.maxTotal) return 'total';
    if (this.ownedBy(caller) >= this.maxPerOwner) return 'owner';
    this.open.set(session, caller);
    return 'ok';
  }
}

describe('Property 11: session admission and ownership', () => {
  test('SessionRegistry matches the model: caps hold and only the opener can look a session up', () => {
    fc.assert(
      fc.property(capsArb, fc.array(opArb, { maxLength: 60 }), (caps, ops) => {
        const registry = new SessionRegistry<string>({ ...caps, idleTimeoutMs: 1_000_000, now: () => 0 });
        const model = new Model(caps.maxTotal, caps.maxPerOwner);

        for (const op of ops) {
          const sid = SESSION_IDS[op.session];
          if (op.kind === 'open') {
            const expected = model.admit(sid, op.caller);
            const got = registry.admit(sid, CALLERS[op.caller], fp(op.caller), sid);
            if (expected === 'ok') {
              expect(got).toEqual({ ok: true });
            } else {
              expect(got).toEqual({ ok: false, reason: expected });
            }
          } else if (op.kind === 'post') {
            const owner = model.open.get(sid);
            const got = registry.lookup(sid, fp(op.caller));
            if (owner === op.caller) {
              expect(got).toBe(sid);
            } else {
              expect(got).toBeUndefined();
            }
          } else {
            expect(registry.remove(sid)).toBe(model.open.delete(sid));
          }

          // (a) caps are never exceeded
          expect(registry.size).toBe(model.open.size);
          expect(registry.size).toBeLessThanOrEqual(caps.maxTotal);
          CALLERS.forEach((c, i) => {
            expect(registry.countFor(c)).toBe(model.ownedBy(i));
            expect(registry.countFor(c)).toBeLessThanOrEqual(caps.maxPerOwner);
          });
        }
      }),
      { numRuns: 200 }
    );
  });

  test('registry rejects a missing fingerprint for every open session', () => {
    fc.assert(
      fc.property(capsArb, callerArb, sessionArb, (caps, caller, session) => {
        const registry = new SessionRegistry<string>({ ...caps, idleTimeoutMs: 1_000_000, now: () => 0 });
        registry.admit(SESSION_IDS[session], CALLERS[caller], fp(caller), 'v');
        expect(registry.lookup(SESSION_IDS[session], undefined)).toBeUndefined();
      }),
      { numRuns: 50 }
    );
  });

  test('createRequestHandler: SSE open is capped (503) and POST succeeds (202) only for the opener (else 400)', async () => {
    await fc.assert(
      fc.asyncProperty(capsArb, fc.array(opArb, { maxLength: 30 }), async (caps, ops) => {
        const registry = new SessionRegistry<PostTarget>({ ...caps, idleTimeoutMs: 1_000_000, now: () => 0 });
        const model = new Model(caps.maxTotal, caps.maxPerOwner);

        const handler = createRequestHandler({
          config: { allowedHosts: ['localhost'], allowedOrigins: [] },
          authenticate: (req) => {
            const idx = Number(req.headers['x-caller']);
            return { allowed: true, fingerprint: fp(idx) };
          },
          openSseSession: async (req, res, auth) => {
            const sid = String(req.headers['x-session']);
            const target: PostTarget = {
              handlePostMessage: async (_r, response) => {
                response.writeHead(202).end('Accepted');
              }
            };
            const outcome = registry.admit(sid, auth.fingerprint ?? '', auth.fingerprint ?? '', target);
            if (!outcome.ok) throw new SessionLimitError(outcome.reason === 'owner' ? 'owner' : 'total');
            res.writeHead(200).end('sse');
          },
          getSession: (sessionId, auth) => registry.lookup(sessionId, auth.fingerprint),
          runAsPrincipal: (_p, fn) => fn(),
          onError: () => undefined
        });

        for (const op of ops) {
          const sid = SESSION_IDS[op.session];
          if (op.kind === 'close') {
            expect(registry.remove(sid)).toBe(model.open.delete(sid));
          } else if (op.kind === 'open') {
            const expected = model.admit(sid, op.caller);
            const out = await call(handler, 'GET', '/sse', { 'x-caller': String(op.caller), 'x-session': sid });
            // A duplicate id is rejected by the registry and surfaces as a 503 too.
            expect(out.status).toBe(expected === 'ok' ? 200 : 503);
          } else {
            const isOwner = model.open.get(sid) === op.caller;
            const out = await call(
              handler,
              'POST',
              `/mcp?sessionId=${sid}`,
              { 'x-caller': String(op.caller), 'content-type': 'application/json' },
              JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })
            );
            expect(out.status).toBe(isOwner ? 202 : 400);
          }
          expect(registry.size).toBeLessThanOrEqual(caps.maxTotal);
          expect(registry.size).toBe(model.open.size);
        }
      }),
      { numRuns: 100 }
    );
  });
});

async function call(
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void>,
  method: string,
  url: string,
  extra: Record<string, string>,
  body = ''
): Promise<{ status: number | undefined }> {
  const req = Readable.from(body.length > 0 ? [Buffer.from(body, 'utf8')] : []) as unknown as IncomingMessage;
  req.method = method;
  req.url = url;
  req.headers = { host: 'localhost', ...extra };

  let status: number | undefined;
  const headers = new Set<string>();
  const res = {
    headersSent: false,
    writableEnded: false,
    setHeader(name: string) {
      headers.add(name.toLowerCase());
    },
    hasHeader(name: string) {
      return headers.has(name.toLowerCase());
    },
    writeHead(code: number) {
      status = code;
      res.headersSent = true;
      return res;
    },
    end() {
      if (status === undefined) status = 200;
      res.headersSent = true;
      res.writableEnded = true;
      return res;
    }
  };
  await handler(req, res as unknown as ServerResponse);
  return { status };
}
