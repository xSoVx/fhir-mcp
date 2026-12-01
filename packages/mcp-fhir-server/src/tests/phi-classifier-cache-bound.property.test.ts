import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { PHIClassifier } from '../security/phi-classifier.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 7: The PHI classification cache stays bounded under any insertion sequence.
 *
 * **Validates: Requirements 4.12**
 *
 * For any sequence of resource classifications (varying type, id, and content)
 * exceeding the cache's configured capacity, the cache's entry count never
 * exceeds the configured bound after each insertion.
 *
 * Generated values are letters only so no digit run or credential-shaped
 * value can appear.
 */

const NUM_RUNS = 100;

const word = fc.stringMatching(/^[a-z]{1,10}$/);
const resourceType = fc.constantFrom('Patient', 'Observation', 'Condition', 'Encounter', 'Organization', 'Basic');

const resource = fc.record({
  resourceType,
  id: word,
  status: word,
  note: word
});

describe('Property 7: classification cache stays bounded', () => {
  test('size never exceeds maxEntries after each insertion', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 20 }),
        fc.constantFrom(1, 1000, 60_000),
        fc.array(resource, { minLength: 0, maxLength: 120 }),
        (maxEntries, ttlMs, sequence) => {
          const classifier = new PHIClassifier({ maxEntries, ttlMs });
          for (const r of sequence) {
            classifier.classifyResource(r);
            if (classifier.getCacheStats().size > maxEntries) return false;
          }
          return true;
        }
      ),
      { numRuns: NUM_RUNS }
    );
  });

  test('bound holds when sequence is guaranteed to exceed capacity with distinct resources', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 10 }),
        fc.uniqueArray(word, { minLength: 11, maxLength: 60 }),
        resourceType,
        (maxEntries, ids, type) => {
          const classifier = new PHIClassifier({ maxEntries, ttlMs: 60_000 });
          for (const id of ids) {
            classifier.classifyResource({ resourceType: type, id });
            if (classifier.getCacheStats().size > maxEntries) return false;
          }
          // Capacity is exceeded by input, so the cache must be exactly full.
          return classifier.getCacheStats().size === maxEntries;
        }
      ),
      { numRuns: NUM_RUNS }
    );
  });

  test('maxEntries of zero never stores anything', () => {
    fc.assert(
      fc.property(fc.array(resource, { maxLength: 30 }), (sequence) => {
        const classifier = new PHIClassifier({ maxEntries: 0, ttlMs: 60_000 });
        for (const r of sequence) {
          classifier.classifyResource(r);
          if (classifier.getCacheStats().size !== 0) return false;
        }
        return true;
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('default bound holds beyond the default capacity', () => {
    const classifier = new PHIClassifier();
    const cap = PHIClassifier.DEFAULT_CACHE_MAX_ENTRIES;
    for (let i = 0; i < cap + 50; i++) {
      classifier.classifyResource({ resourceType: 'Observation', id: `r${i.toString(36).replace(/[0-9]/g, 'x')}-${'a'.repeat(i % 7)}`, note: 'x'.repeat(i) });
      expect(classifier.getCacheStats().size).toBeLessThanOrEqual(cap);
    }
    expect(classifier.getCacheStats().size).toBe(cap);
  });
});
