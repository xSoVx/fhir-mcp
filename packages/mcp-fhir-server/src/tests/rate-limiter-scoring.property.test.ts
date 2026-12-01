import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { RateLimiter, type RateLimitRequest } from '../security/rate-limiter.js';

/**
 * Property 12: Rate-limiter scoring is a deterministic function of call timing,
 * bounded by connection.
 *
 * **Validates: Requirements 6.1, 6.2, 6.4, 6.5, 6.6**
 *
 * All tests drive the limiter through the injectable clock, so no wall time
 * passes and nothing here is flaky.
 */

const MINUTE = 60_000;
const BLOCK_MS = 15 * MINUTE;
const START = 1e12;

/** Gaps straddling the 100 ms and 1000 ms heuristic thresholds, and decay-scale gaps. */
const gapArb = fc.constantFrom(0, 1, 50, 99, 100, 101, 500, 999, 1000, 5000, 30_000, MINUTE, 5 * MINUTE, BLOCK_MS);

/** At most 40 calls, so the per-minute request cap (100) is never what denies a call. */
const gapsArb = fc.array(gapArb, { minLength: 1, maxLength: 40 });

function makeClock(start: number) {
  let t = start;
  return {
    now: () => t,
    set: (v: number) => {
      t = v;
    },
    advance: (d: number) => {
      t += d;
    }
  };
}

function req(connectionId: string | undefined, sessionId = 'session-x'): RateLimitRequest {
  return { sessionId, connectionId, userId: 'principal-1', operation: 'read' };
}

interface Outcome {
  allowed: boolean;
  reason?: string;
}

/** Run a gap script against one connection on a fresh limiter. */
function run(gaps: number[], start: number, connectionId = 'conn-a'): Outcome[] {
  const clock = makeClock(start);
  const limiter = new RateLimiter({ now: clock.now });
  try {
    return gaps.map((gap) => {
      clock.advance(gap);
      const r = limiter.checkRateLimit(req(connectionId));
      return { allowed: r.allowed, reason: r.reason };
    });
  } finally {
    limiter.dispose();
  }
}

/** Independent reference model of the documented scoring rules. */
function model(gaps: number[]): boolean[] {
  let state: { score: number; last: number; blockedUntil?: number } | undefined;
  let t = 0;
  return gaps.map((gap) => {
    t += gap;
    if (!state) {
      state = { score: 0, last: t };
      return true;
    }
    if (state.blockedUntil !== undefined && state.blockedUntil > t) return false;
    const blockedUntil = state.blockedUntil !== undefined && state.blockedUntil > t ? state.blockedUntil : undefined;
    const diff = t - state.last;
    let score = Math.max(0, state.score - 10 * (Math.max(0, diff) / MINUTE));
    if (diff < 100) score += 10;
    else if (diff < 1000) score += 5;
    state = { score, last: t, blockedUntil };
    if (score > 100) {
      state.blockedUntil = t + BLOCK_MS;
      return false;
    }
    return true;
  });
}

describe('Property 12: rate-limiter scoring', () => {
  test('outcomes depend only on call timing, not on the absolute clock value', () => {
    fc.assert(
      fc.property(gapsArb, fc.integer({ min: 0, max: 5e11 }), (gaps, offset) => {
        expect(run(gaps, START)).toEqual(run(gaps, START + offset));
      }),
      { numRuns: 200 }
    );
  });

  test('allow/deny sequence matches the reference model (decay on read, per-call burst score, time-limited block)', () => {
    fc.assert(
      fc.property(gapsArb, (gaps) => {
        const actual = run(gaps, START);
        expect(actual.map((o) => o.allowed)).toEqual(model(gaps));
        for (const o of actual) {
          if (!o.allowed) expect(o.reason).toBe('suspicious_activity');
        }
      }),
      { numRuns: 300 }
    );
  });

  test('a connection result sequence is unaffected by traffic on other connections', () => {
    fc.assert(
      fc.property(gapsArb, gapsArb, (gapsA, gapsB) => {
        const alone = run(gapsA, START, 'conn-a');

        // Interleave: before each A call, replay B calls at the same instant.
        const clock = makeClock(START);
        const limiter = new RateLimiter({ now: clock.now });
        try {
          const mixed: Outcome[] = gapsA.map((gap, i) => {
            clock.advance(gap);
            const bCalls = gapsB[i % gapsB.length] % 5;
            for (let k = 0; k < bCalls; k++) limiter.checkRateLimit(req('conn-b'));
            const r = limiter.checkRateLimit(req('conn-a'));
            return { allowed: r.allowed, reason: r.reason };
          });
          expect(mixed).toEqual(alone);
        } finally {
          limiter.dispose();
        }
      }),
      { numRuns: 100 }
    );
  });

  test('limits are keyed on connectionId, with sessionId only as a fallback', () => {
    const clock = makeClock(START);
    const limiter = new RateLimiter({ now: clock.now });
    try {
      // Same connection, rotating session ids: still one burst identity.
      let denied = false;
      for (let i = 0; i < 15; i++) {
        const r = limiter.checkRateLimit(req('conn-a', `session-${i}`));
        if (!r.allowed) denied = true;
      }
      expect(denied).toBe(true);

      // Same session id, different connection: independent and allowed.
      expect(limiter.checkRateLimit(req('conn-other', 'session-0')).allowed).toBe(true);

      // No connection id: falls back to the session id as the identity.
      expect(limiter.checkRateLimit(req(undefined, 'session-fallback')).allowed).toBe(true);
      expect(limiter.checkRateLimit(req('session-fallback', 'unrelated')).allowed).toBe(true);
    } finally {
      limiter.dispose();
    }
  });

  test('15 back-to-back calls from one connection, then 15 minutes, allows the next call', () => {
    const clock = makeClock(START);
    const limiter = new RateLimiter({ now: clock.now });
    try {
      const burst = Array.from({ length: 15 }, () => limiter.checkRateLimit(req('conn-a')));

      // The burst heuristic engages: the first calls pass, the tail is blocked.
      expect(burst[0].allowed).toBe(true);
      expect(burst[14].allowed).toBe(false);
      expect(burst[14].reason).toBe('suspicious_activity');

      // Still blocked shortly before the block ends (block is time-limited, not extended).
      clock.advance(BLOCK_MS - 1);
      expect(limiter.checkRateLimit(req('conn-a')).allowed).toBe(false);

      // 15 minutes after the burst the connection recovers.
      clock.set(START + BLOCK_MS);
      const next = limiter.checkRateLimit(req('conn-a'));
      expect(next.allowed).toBe(true);
      expect(next.reason).toBeUndefined();
    } finally {
      limiter.dispose();
    }
  });

  test('a burst on one connection does not block another connection of the same principal', () => {
    const clock = makeClock(START);
    const limiter = new RateLimiter({ now: clock.now });
    try {
      for (let i = 0; i < 15; i++) limiter.checkRateLimit(req('conn-a'));
      expect(limiter.checkRateLimit(req('conn-a')).allowed).toBe(false);
      expect(limiter.checkRateLimit(req('conn-b')).allowed).toBe(true);
    } finally {
      limiter.dispose();
    }
  });

  test('any burst followed by a 15 minute pause recovers on the next call', () => {
    fc.assert(
      fc.property(fc.integer({ min: 12, max: 40 }), (calls) => {
        const clock = makeClock(START);
        const limiter = new RateLimiter({ now: clock.now });
        try {
          for (let i = 0; i < calls; i++) limiter.checkRateLimit(req('conn-a'));
          clock.advance(BLOCK_MS);
          expect(limiter.checkRateLimit(req('conn-a')).allowed).toBe(true);
        } finally {
          limiter.dispose();
        }
      }),
      { numRuns: 30 }
    );
  });
});
