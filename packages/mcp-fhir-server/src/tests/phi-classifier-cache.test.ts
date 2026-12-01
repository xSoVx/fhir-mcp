import { describe, test, expect } from '@jest/globals';
import { PHIClassifier } from '../security/phi-classifier.js';

/**
 * Requirement 4.12 (M-12) - the classification cache is bounded by size and
 * TTL and keyed by a digest of at least 128 bits.
 */
const obs = (n: number) => ({ resourceType: 'Observation', id: `obs-${n}`, status: 'final' });
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

describe('PHIClassifier cache', () => {
  test('entry count never exceeds maxEntries', () => {
    const c = new PHIClassifier({ maxEntries: 5 });
    for (let i = 0; i < 50; i++) {
      c.classifyResource(obs(i));
      expect(c.getCacheStats().size).toBeLessThanOrEqual(5);
    }
    expect(c.getCacheStats().size).toBe(5);
  });

  test('default bound applies when no options are given', () => {
    const c = new PHIClassifier();
    for (let i = 0; i < PHIClassifier.DEFAULT_CACHE_MAX_ENTRIES + 20; i++) {
      c.classifyResource(obs(i));
    }
    expect(c.getCacheStats().size).toBe(PHIClassifier.DEFAULT_CACHE_MAX_ENTRIES);
  });

  test('identical resource is served from cache; hit rate is tracked', () => {
    const c = new PHIClassifier();
    const first = c.classifyResource(obs(1));
    const second = c.classifyResource(obs(1));
    expect(second).toBe(first);
    expect(c.getCacheStats().hitRate).toBe(0.5);
  });

  test('expired entries are recomputed', async () => {
    const c = new PHIClassifier({ ttlMs: 20 });
    const first = c.classifyResource(obs(1));
    await sleep(40);
    const second = c.classifyResource(obs(1));
    expect(second).not.toBe(first);
    expect(second).toEqual(first);
    expect(c.getCacheStats().size).toBe(1);
  });

  test('maxEntries 0 disables caching', () => {
    const c = new PHIClassifier({ maxEntries: 0 });
    c.classifyResource(obs(1));
    expect(c.getCacheStats().size).toBe(0);
  });

  test('keys are at least 128-bit digests and hold no resource content', () => {
    const c = new PHIClassifier();
    c.classifyResource(obs(1));
    const keys = Array.from((c as any).classificationCache.keys()) as string[];
    expect(keys).toHaveLength(1);
    expect(keys[0]).toMatch(/^[0-9a-f]{32,}$/);
    expect(keys[0]).not.toContain('obs-1');
  });

  test('clearCache empties the cache', () => {
    const c = new PHIClassifier();
    c.classifyResource(obs(1));
    c.clearCache();
    expect(c.getCacheStats()).toEqual({ size: 0, hitRate: 0 });
  });
});
