import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { scalarSearchParamsSchema } from '../tools/schemas.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 5: Search parameter validation accepts only well-shaped params.
 *
 * **Validates: Requirements 3.9, 3.10**
 *
 * The oracle below is written from the property statement, not from the
 * implementation: accept iff every key matches the identifier pattern, every
 * value is a bounded string/number/boolean or array of those, `_count` is at
 * most 1000, and no advanced key is present unless explicitly enabled.
 *
 * Task 16.6: the rules now live in the zod schemas (tools/schemas.ts); this
 * property targets the scalar-valued rule set directly.
 */

/** Issue messages only: the path of a zod issue can name a key, the message never does. */
const accepts = (params: unknown, allowAdvanced: boolean): { ok: boolean; messages: string[] } => {
  const result = scalarSearchParamsSchema({ allowAdvancedSearchParams: allowAdvanced }).safeParse(params);
  return result.success
    ? { ok: true, messages: [] }
    : { ok: false, messages: result.error.issues.map((i) => i.message) };
};

const NUM_RUNS = 200;
const ADVANCED = ['_include', '_revinclude', '_has', '_filter'];

// Oracle ------------------------------------------------------------------

const IDENT = /^[A-Za-z][A-Za-z0-9_-]*$/;

function boundedScalar(v: unknown): boolean {
  if (typeof v === 'string') return v.length <= 500;
  if (typeof v === 'number') return Number.isFinite(v);
  return typeof v === 'boolean';
}

function boundedValue(v: unknown): boolean {
  if (Array.isArray(v)) return v.length <= 100 && v.every(boundedScalar);
  return boundedScalar(v);
}

function shouldAccept(params: Record<string, unknown>, allowAdvanced: boolean): boolean {
  return Object.entries(params).every(([key, value]) => {
    if (!IDENT.test(key) && !/^_[A-Za-z]+$/.test(key)) return false;
    if (!allowAdvanced && ADVANCED.includes(key.toLowerCase())) return false;
    if (key === '_count') {
      return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 1000;
    }
    return boundedValue(value);
  });
}

// Arbitraries -------------------------------------------------------------

const plainKey = fc
  .stringMatching(/^[a-z][a-z0-9_-]{0,20}$/)
  .filter(k => !ADVANCED.includes(k));

const advancedKey = fc
  .constantFrom(...ADVANCED)
  .chain(k => fc.constantFrom(k, k.toUpperCase(), k[0] + k.slice(1).toUpperCase()));

const malformedKey = fc.oneof(
  fc.stringMatching(/^[a-z]{1,5}[ !@#$%^&*()/\\?=][a-z]{0,5}$/),
  fc.stringMatching(/^[0-9][a-z0-9]{0,8}$/),
  fc.constant(''),
  fc.constant('a'.repeat(101) + '!')
);

const key = fc.oneof(
  { arbitrary: plainKey, weight: 6 },
  { arbitrary: advancedKey, weight: 1 },
  { arbitrary: malformedKey, weight: 1 }
);

const word = fc.stringMatching(/^[a-z ]{0,40}$/);
const scalar = fc.oneof(
  word,
  fc.integer({ min: -100000, max: 100000 }),
  fc.boolean()
);

const wellShapedValue = fc.oneof(scalar, fc.array(scalar, { maxLength: 10 }));

const badValue = fc.oneof(
  fc.constant(null),
  fc.constant(undefined),
  fc.constant(Number.NaN),
  fc.constant(Number.POSITIVE_INFINITY),
  fc.record({ nested: fc.integer() }),
  fc.integer({ min: 501, max: 800 }).map(n => 'x'.repeat(n)),
  fc.integer({ min: 101, max: 150 }).map(n => new Array(n).fill('x')),
  fc.array(fc.record({ a: fc.boolean() }), { minLength: 1, maxLength: 3 })
);

const value = fc.oneof({ arbitrary: wellShapedValue, weight: 5 }, { arbitrary: badValue, weight: 1 });

const countValue = fc.oneof(
  fc.integer({ min: 1, max: 1000 }),
  fc.integer({ min: 1001, max: 1000000 }),
  fc.integer({ min: -1000, max: 0 }),
  fc.double({ min: 1, max: 1000, noInteger: true, noNaN: true })
);

const paramsArb: fc.Arbitrary<Record<string, unknown>> = fc
  .tuple(
    fc.array(fc.tuple(key, value), { maxLength: 6 }),
    fc.option(countValue, { nil: undefined })
  )
  .map(([entries, count]) => {
    const obj = Object.fromEntries(entries);
    if (count !== undefined) obj._count = count;
    return obj;
  });

// Properties --------------------------------------------------------------

describe('Property 5: search parameter validation accepts only well-shaped params', () => {
  test('accepts iff every key, value, _count and advanced-key rule holds', () => {
    fc.assert(
      fc.property(paramsArb, fc.boolean(), (params, allowAdvanced) => {
        const result = accepts(params, allowAdvanced);
        expect(result.ok).toBe(shouldAccept(params, allowAdvanced));
        expect(result.ok).toBe(result.messages.length === 0);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('advanced keys are rejected by default and accepted when enabled', () => {
    fc.assert(
      fc.property(advancedKey, wellShapedValue, (k, v) => {
        const params = { [k]: v };
        expect(accepts(params, false).ok).toBe(false);
        expect(accepts(params, true).ok).toBe(true);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('_count above 1000 is rejected even when advanced params are enabled', () => {
    fc.assert(
      fc.property(fc.integer({ min: 1001, max: 10_000_000 }), fc.boolean(), (n, allowAdvanced) => {
        expect(accepts({ _count: n }, allowAdvanced).ok).toBe(false);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  // Why this is not `messages.every(m => !m.includes(key))`: the rejection
  // message is a FIXED sentence, and a short generated key such as 'd ', 'h ',
  // 'd s' or 'ed s' is a substring of it ("Unrecogni[ze]d [s]earch ..."). That
  // is a false positive, not a leak, and it made the test fail on rare seeds.
  // Echo is proved absent two ways that cannot false-positive: (1) the message
  // set is IDENTICAL for every malformed key, so it cannot depend on the key at
  // all; (2) a long unique key never appears in it.
  test('error messages never echo a malformed key (message set is key-independent)', () => {
    const reference = accepts({ '!reference-key!': 'x' }, false);
    expect(reference.ok).toBe(false);
    expect(reference.messages.length).toBeGreaterThan(0);

    fc.assert(
      fc.property(malformedKey.filter(k => k.length > 0), k => {
        const result = accepts({ [k]: 'x' }, false);
        expect(result.ok).toBe(false);
        expect(result.messages).toEqual(reference.messages);
      }),
      { numRuns: NUM_RUNS }
    );
  });

  test('a short key that is a substring of the fixed message is not a leak', () => {
    // The previously flaky shapes, pinned as examples. The oracle (does the
    // message depend on the key?) says no for every one of them.
    const reference = accepts({ '!reference-key!': 'x' }, false).messages;
    for (const k of ['d ', 'h ', 'd s', 'h p', 'ed s']) {
      expect(reference.some(m => m.includes(k))).toBe(true);
      expect(accepts({ [k]: 'x' }, false).messages).toEqual(reference);
    }
  });

  test('a long unique malformed key never appears in any message', () => {
    // 12+ upper-case/digit characters plus a symbol: cannot occur in the fixed
    // sentence, so `includes` is a sound leak oracle for this arbitrary.
    const uniqueKey = fc.stringMatching(/^[A-Z0-9]{12,20}[ !@#$%^&*()/\\?=]$/);
    fc.assert(
      fc.property(uniqueKey, k => {
        const result = accepts({ [k]: 'x' }, false);
        expect(result.ok).toBe(false);
        expect(result.messages.length).toBeGreaterThan(0);
        expect(result.messages.every(m => !m.includes(k))).toBe(true);
        expect(result.messages.every(m => !m.includes(k.slice(0, 8)))).toBe(true);
      }),
      { numRuns: NUM_RUNS }
    );
  });
});
