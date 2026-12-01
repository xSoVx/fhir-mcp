import { describe, test, expect, afterEach } from '@jest/globals';
import { RateLimiter, RateLimitRequest } from '../security/rate-limiter.js';
import { SecurityMiddleware } from '../security/security-middleware.js';
import { PHILevel } from '../types/phi-types.js';

const MINUTE = 60 * 1000;

function req(connectionId: string, extra: Partial<RateLimitRequest> = {}): RateLimitRequest {
  return { userId: 'shared-principal', sessionId: connectionId, connectionId, operation: 'fhir.read', ...extra };
}

describe('RateLimiter', () => {
  const limiters: RateLimiter[] = [];
  const make = (clock: { t: number }, options = {}) => {
    const l = new RateLimiter({ now: () => clock.t, ...options });
    limiters.push(l);
    return l;
  };
  afterEach(() => {
    limiters.splice(0).forEach(l => l.dispose());
  });

  test('keys limits on connectionId, not on a shared principal', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock);
    const write = (id: string) => req(id, { operation: 'fhir.create' }); // write limit: 10/min
    for (let i = 0; i < 10; i++) {
      l.checkRateLimit(write('conn-a'));
      clock.t += 1000;
    }
    expect(l.checkRateLimit(write('conn-a')).reason).toBe('rate_limited');
    expect(l.checkRateLimit(write('conn-b')).allowed).toBe(true);
  });

  test('a burst on one connection does not block another connection', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock);
    const results = Array.from({ length: 15 }, () => l.checkRateLimit(req('conn-a')));
    expect(results.some(r => r.reason === 'suspicious_activity')).toBe(true);
    expect(l.checkRateLimit(req('conn-b')).allowed).toBe(true);
  });

  test('15 back-to-back calls, then 15 minutes later the next call is allowed', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock);
    for (let i = 0; i < 15; i++) l.checkRateLimit(req('conn-a'));
    expect(l.checkRateLimit(req('conn-a')).allowed).toBe(false);
    clock.t += 15 * MINUTE;
    expect(l.checkRateLimit(req('conn-a')).allowed).toBe(true);
  });

  test('a time-limited block is still enforced before it expires', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock);
    for (let i = 0; i < 15; i++) l.checkRateLimit(req('conn-a'));
    clock.t += 14 * MINUTE;
    expect(l.checkRateLimit(req('conn-a')).reason).toBe('suspicious_activity');
  });

  test('suspicion is not added to the manual IP block list', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock);
    for (let i = 0; i < 15; i++) l.checkRateLimit(req('conn-a', { ipAddress: '203.0.113.7' }));
    expect(l.isIPBlocked('203.0.113.7')).toBe(false);
  });

  test('manual IP block with a duration expires by time without a timer', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock);
    l.blockIP('203.0.113.8', MINUTE);
    expect(l.checkRateLimit(req('c', { ipAddress: '203.0.113.8' })).reason).toBe('ip_blocked');
    clock.t += MINUTE;
    expect(l.checkRateLimit(req('c', { ipAddress: '203.0.113.8' })).allowed).toBe(true);
  });

  test('bounds both maps by evicting the oldest entries', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock, { maxEntries: 5 });
    for (let i = 0; i < 50; i++) {
      l.checkRateLimit(req(`conn-${i}`));
      clock.t += 1000;
    }
    expect(l.getStats().activeKeys).toBeLessThanOrEqual(5);
    expect((l as any).suspiciousActivity.size).toBeLessThanOrEqual(5);
  });

  test('cleanup deletes idle suspicion entries by age even when the score is non-zero', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock, { suspicionTtlMs: MINUTE });
    for (let i = 0; i < 5; i++) l.checkRateLimit(req('conn-a')); // non-zero score
    clock.t += 2 * MINUTE;
    (l as any).cleanup();
    expect((l as any).suspiciousActivity.has('conn-a')).toBe(false);
  });

  test('cleanup timer is unref()d', () => {
    const l = new RateLimiter();
    limiters.push(l);
    expect((l as any).cleanupTimer.hasRef()).toBe(false);
  });

  test('uses phi_strict for PHI-level requests once it is registered', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock);
    l.addConfig('phi_strict', { windowMs: MINUTE, maxRequests: 2 });
    const r = req('conn-a', { phiLevel: PHILevel.IDENTIFIABLE });
    expect(l.getStatus(r).configUsed).toBe('phi_strict');
    l.checkRateLimit(r);
    clock.t += 1000;
    l.checkRateLimit(r);
    clock.t += 1000;
    expect(l.checkRateLimit(r).reason).toBe('rate_limited');
  });

  test('has no emergencyBypass', () => {
    expect((new RateLimiter() as any).emergencyBypass).toBeUndefined();
  });

  test('has no emergency bucket: an emergency-named operation uses the default bucket', () => {
    const clock = { t: 1_000_000 };
    const l = make(clock);
    expect((l as any).configs.has('emergency')).toBe(false);
    expect(l.getStatus(req('conn-a', { operation: 'emergency.read' })).configUsed).toBe('default');
  });
});

describe('SecurityMiddleware.reset', () => {
  test('clears both rate limiter maps', async () => {
    const mw = new SecurityMiddleware({ enableAuditLogging: false, healthcareCompliant: false });
    const limiter = (mw as any).rateLimiter as RateLimiter;
    try {
      await mw.processRequest({ sessionId: 's1', operation: 'fhir.read', phiLevel: PHILevel.NONE });
      expect((limiter as any).requestCounts.size).toBeGreaterThan(0);
      expect((limiter as any).suspiciousActivity.size).toBeGreaterThan(0);
      mw.reset();
      expect((limiter as any).requestCounts.size).toBe(0);
      expect((limiter as any).suspiciousActivity.size).toBe(0);
      expect((mw as any).handleEmergencyBypass).toBeUndefined();
    } finally {
      limiter.dispose();
    }
  });
});
