import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { RateLimiter } from '../security/rate-limiter.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 13: Rate-limiter internal maps stay bounded under any call volume.
 *
 * **Validates: Requirements 6.3**
 *
 * Inputs are generated placeholders only; no identifiers, phone-shaped or
 * credential-shaped values are used. Time is driven by an injectable clock.
 */

const TTL_MS = 10_000;

interface Internals {
  requestCounts: Map<string, { count: number; resetTime: number }>;
  suspiciousActivity: Map<string, { score: number; lastActivity: number }>;
  cleanup(): void;
}

const internals = (rl: RateLimiter): Internals => rl as unknown as Internals;

const connectionId = fc.stringMatching(/^conn-[a-z0-9]{1,6}$/);
const ipLabel = fc.option(fc.stringMatching(/^ip-[a-z]{1,4}$/), { nil: undefined });
const operation = fc.constantFrom(
  'fhir.read', 'fhir.search', 'fhir.create', 'fhir.update', 'emergency.read', 'terminology.lookup'
);

const call = fc.record({
  connectionId,
  operation,
  ipAddress: ipLabel,
  hasUser: fc.boolean(),
  // Clock step before this call; 0 produces bursts, large values cross windows and TTL.
  advanceMs: fc.constantFrom(0, 1, 50, 500, 5_000, 61_000, 3 * TTL_MS)
});

/** More distinct connections than the bound, so eviction is always exercised. */
const callSequence = (maxEntries: number) =>
  fc.array(call, { minLength: maxEntries + 1, maxLength: maxEntries * 8 + 40 });

describe('Property 13: rate-limiter maps stay bounded', () => {
  test('requestCounts and suspiciousActivity never exceed maxEntries after any call', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 12 }).chain(maxEntries =>
          fc.record({ maxEntries: fc.constant(maxEntries), calls: callSequence(maxEntries) })
        ),
        ({ maxEntries, calls }) => {
          let clock = 1_000_000;
          const rl = new RateLimiter({
            now: () => clock,
            maxEntries,
            suspicionTtlMs: TTL_MS,
            cleanupIntervalMs: 24 * 60 * 60 * 1000
          });
          try {
            const maps = internals(rl);
            for (const c of calls) {
              clock += c.advanceMs;
              rl.checkRateLimit({
                sessionId: 'unused',
                connectionId: c.connectionId,
                operation: c.operation,
                ipAddress: c.ipAddress,
                userId: c.hasUser ? 'user-placeholder' : undefined
              });
              expect(maps.requestCounts.size).toBeLessThanOrEqual(maxEntries);
              expect(maps.suspiciousActivity.size).toBeLessThanOrEqual(maxEntries);
            }
            maps.cleanup();
            expect(maps.requestCounts.size).toBeLessThanOrEqual(maxEntries);
            expect(maps.suspiciousActivity.size).toBeLessThanOrEqual(maxEntries);
          } finally {
            rl.dispose();
          }
        }
      ),
      { numRuns: 100 }
    );
  });

  test('cleanup only evicts entries at least as old as the age threshold', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 12 }).chain(maxEntries =>
          fc.record({
            maxEntries: fc.constant(maxEntries),
            calls: callSequence(maxEntries),
            finalAdvanceMs: fc.constantFrom(0, 1_000, TTL_MS, TTL_MS + 1, 61_000, 3 * TTL_MS)
          })
        ),
        ({ maxEntries, calls, finalAdvanceMs }) => {
          let clock = 1_000_000;
          const rl = new RateLimiter({
            now: () => clock,
            maxEntries,
            suspicionTtlMs: TTL_MS,
            cleanupIntervalMs: 24 * 60 * 60 * 1000
          });
          try {
            const maps = internals(rl);
            for (const c of calls) {
              clock += c.advanceMs;
              rl.checkRateLimit({
                sessionId: 'unused',
                connectionId: c.connectionId,
                operation: c.operation,
                ipAddress: c.ipAddress
              });
            }
            clock += finalAdvanceMs;

            const suspicionBefore = new Map(
              Array.from(maps.suspiciousActivity, ([k, v]) => [k, { ...v }])
            );
            const countsBefore = new Map(
              Array.from(maps.requestCounts, ([k, v]) => [k, { ...v }])
            );

            maps.cleanup();

            for (const [key, entry] of suspicionBefore) {
              const kept = maps.suspiciousActivity.has(key);
              const age = clock - entry.lastActivity;
              // Evicted => at least as old as the threshold; kept => not older.
              if (!kept) expect(age).toBeGreaterThan(TTL_MS);
              else expect(age).toBeLessThanOrEqual(TTL_MS);
            }
            for (const [key, entry] of countsBefore) {
              const kept = maps.requestCounts.has(key);
              // Evicted => window already elapsed; kept => window still open.
              if (!kept) expect(entry.resetTime).toBeLessThanOrEqual(clock);
              else expect(entry.resetTime).toBeGreaterThan(clock);
            }
            expect(maps.requestCounts.size).toBeLessThanOrEqual(maxEntries);
            expect(maps.suspiciousActivity.size).toBeLessThanOrEqual(maxEntries);
          } finally {
            rl.dispose();
          }
        }
      ),
      { numRuns: 100 }
    );
  });

  test('cleanup timer is unref-ed so an idle limiter does not hold the process open', () => {
    const rl = new RateLimiter({ cleanupIntervalMs: 60_000 });
    try {
      const timer = (rl as unknown as { cleanupTimer?: NodeJS.Timeout }).cleanupTimer;
      expect(timer).toBeDefined();
      expect(timer!.hasRef()).toBe(false);
    } finally {
      rl.dispose();
    }
  });
});
