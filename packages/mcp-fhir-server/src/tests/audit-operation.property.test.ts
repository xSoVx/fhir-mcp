import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import fc from 'fast-check';
import { AuditLogger, OPERATION_UNKNOWN } from '../security/audit-logger.js';

/**
 * Feature: mcp-registry-publish-remediation, Property 16:
 * Audit operation values are always pattern-safe or the fixed placeholder.
 *
 * **Validates: Requirements 7.10**
 *
 * Scope: AuditLogger only. The "thrown unknown-tool message does not echo the
 * name" clause of Property 16 belongs to the dispatchers (Task 9.4).
 * All generated values are synthetic.
 */

const OPERATION_PATTERN = /^[a-z_]+(\.[a-z_]+)*$/;
const OPERATION_MAX = 64;

let lines: string[] = [];
let errSpy: ReturnType<typeof jest.spyOn>;

beforeEach(() => {
  lines = [];
  errSpy = jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => {
    lines.push(a.map(String).join(' '));
  });
});

afterEach(() => {
  errSpy.mockRestore();
});

function emittedOperation(): string {
  const recs = lines.filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
  expect(recs.length).toBe(1);
  return recs[0].operation;
}

function isSafeOrPlaceholder(op: unknown): boolean {
  return (
    op === OPERATION_UNKNOWN ||
    (typeof op === 'string' && op.length <= OPERATION_MAX && OPERATION_PATTERN.test(op))
  );
}

// Arbitrary text, including control characters, newlines, quotes and non-BMP.
const hostileName = fc.oneof(
  fc.string({ maxLength: 200 }),
  fc.fullUnicodeString({ maxLength: 100 }),
  fc.stringOf(fc.constantFrom('a', 'b', '_', '.', 'A', '0', ' ', '\n', '"', '-', '/', '\u202e'), {
    maxLength: 150
  }),
  // Near-valid shapes: valid body with a hostile suffix/prefix.
  fc
    .tuple(fc.constantFrom('', ' ', '\n', 'X'), fc.constantFrom('', '.', '..', '\n{"a":1}', '1'))
    .map(([p, s]) => `${p}tool_name${s}`)
);

// Names that satisfy the pattern, of any length (including past the cap).
const patternSafeName = fc
  .array(fc.stringOf(fc.constantFrom(...'abcdefghijklmnopqrstuvwxyz_'.split('')), { minLength: 1, maxLength: 30 }), {
    minLength: 1,
    maxLength: 6
  })
  .map((segs) => segs.join('.'));

describe('Property 16: audit operation values', () => {
  test('log() never emits an operation outside the pattern/placeholder set', () => {
    const logger = new AuditLogger(true);
    fc.assert(
      fc.property(hostileName, (name) => {
        lines = [];
        logger.log({ operation: name, success: true });
        const op = emittedOperation();
        expect(isSafeOrPlaceholder(op)).toBe(true);
        // A pattern-safe, in-bounds input is preserved; anything else is replaced whole.
        const inputSafe = name.length <= OPERATION_MAX && OPERATION_PATTERN.test(name);
        expect(op).toBe(inputSafe ? name : OPERATION_UNKNOWN);
      }),
      { numRuns: 300 }
    );
  });

  test('pattern-safe names pass through up to 64 chars and become the placeholder beyond', () => {
    const logger = new AuditLogger(true);
    fc.assert(
      fc.property(patternSafeName, (name) => {
        lines = [];
        logger.log({ operation: name, success: true });
        const op = emittedOperation();
        expect(op).toBe(name.length <= OPERATION_MAX ? name : OPERATION_UNKNOWN);
      }),
      { numRuns: 200 }
    );
  });

  test('a rejected name is never echoed into the emitted record', () => {
    const logger = new AuditLogger(true);
    // Non-pattern names of reasonable size, so substring checks are meaningful.
    const rejected = fc
      .string({ minLength: 3, maxLength: 60 })
      .filter((s) => !OPERATION_PATTERN.test(s) && !'(unknown_tool)'.includes(s));
    fc.assert(
      fc.property(rejected, (name) => {
        lines = [];
        logger.log({ operation: name, success: false });
        const rec = lines.filter((l) => l.startsWith('{'));
        expect(rec.length).toBe(1);
        // Assert on the operation field only. Other fields (e.g. the timestamp)
        // can legitimately contain a short rejected name such as "1:5".
        const operation = JSON.parse(rec[0]).operation;
        expect(operation).toBe(OPERATION_UNKNOWN);
        expect(operation.includes(name)).toBe(false);
      }),
      { numRuns: 200 }
    );
  });

  test('typed helpers keep the constraint on the prefixed operation', () => {
    const logger = new AuditLogger(true);
    fc.assert(
      fc.property(hostileName, fc.boolean(), (name, useFhir) => {
        lines = [];
        if (useFhir) logger.logFhirOperation(name, 'Patient');
        else logger.logTerminologyOperation(name);
        expect(isSafeOrPlaceholder(emittedOperation())).toBe(true);
      }),
      { numRuns: 200 }
    );
  });

  test('safeOperation is total: non-string inputs yield the placeholder', () => {
    fc.assert(
      fc.property(
        fc.oneof(fc.integer(), fc.boolean(), fc.constant(null), fc.constant(undefined), fc.array(fc.string()), fc.object()),
        (value) => {
          expect(AuditLogger.safeOperation(value)).toBe(OPERATION_UNKNOWN);
        }
      ),
      { numRuns: 100 }
    );
  });
});
