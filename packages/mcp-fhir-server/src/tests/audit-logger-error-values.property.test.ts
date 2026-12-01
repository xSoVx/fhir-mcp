import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import fc from 'fast-check';
import { AuditLogger } from '../security/audit-logger.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 15: Audit `error` values are always pattern-safe and never leak the raw message.
 *
 * **Validates: Requirements 7.8, 7.9**
 *
 * Every thrown value is passed through the producer path used in the server
 * (AuditLogger.errorClass -> logFhirOperation -> log) and the emitted record is
 * read back from the audit stream. Generated text is synthetic: letters,
 * punctuation, whitespace and control characters only (no digit runs, no
 * identifier-, phone- or credential-shaped values).
 */

const ERROR_PATTERN = /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/;
const LEAK_WINDOW = 8;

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

function emittedError(thrown: unknown): unknown {
  lines = [];
  new AuditLogger(true).logFhirOperation('read', 'Patient', undefined, false, AuditLogger.errorClass(thrown));
  const recs = lines.filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
  expect(recs).toHaveLength(1);
  return recs[0].error;
}

const textChar = fc.oneof(
  fc.constantFrom(...'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('')),
  fc.constantFrom(' ', '/', ':', '"', "'", '{', '}', '|', '\\', '=', '-', '_', '.', ',', '\n', '\r', '\t', '\u0000', '\u001b', '\u2028'),
  fc.constantFrom('é', 'ж', '患', '👤')
);
const messageText = fc.oneof(
  fc.array(textChar, { minLength: 0, maxLength: 80 }).map((c) => c.join('')),
  // long text
  fc.array(textChar, { minLength: 1, maxLength: 20 }).map((c) => c.join('').repeat(40)),
  // resource-shaped content
  fc.tuple(
    fc.constantFrom('Patient', 'Observation', 'Condition'),
    fc.stringMatching(/^[a-z]{4,12}$/),
    fc.stringMatching(/^[a-z]{4,12}$/)
  ).map(([t, a, b]) => `Resource not found: ${t}/${a} for ${b} name`)
);

const thrown = fc.oneof(
  messageText.map((m) => new Error(m)),
  messageText.map((m) => new TypeError(m)),
  messageText.map((m) => {
    class CustomFailure extends Error {}
    return new CustomFailure(m);
  }),
  // Error whose own name is message-shaped
  messageText.map((m) => Object.assign(new Error(m), { name: m })),
  // non-Error thrown values
  messageText,
  fc.oneof(fc.constant(null), fc.constant(undefined), fc.boolean(), fc.double(), fc.constant(Symbol('s'))),
  messageText.map((m) => ({ message: m })),
  messageText.map((m) => [m]),
  fc.constant(Object.create(null))
);

function rawMessageOf(value: unknown): string | undefined {
  if (value instanceof Error) return value.message;
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && 'message' in value) return String((value as { message: unknown }).message);
  return undefined;
}

describe('Property 15: audit error values', () => {
  test('error is always pattern-safe', () => {
    fc.assert(
      fc.property(thrown, (value) => {
        const out = emittedError(value);
        expect(typeof out).toBe('string');
        expect(out as string).toMatch(ERROR_PATTERN);
      }),
      { numRuns: 200 }
    );
  });

  test('error never contains an 8+ char substring of a non-pattern raw message', () => {
    fc.assert(
      fc.property(thrown, (value) => {
        const out = emittedError(value) as string;
        const msg = rawMessageOf(value);
        if (msg === undefined || ERROR_PATTERN.test(msg)) return;
        for (let i = 0; i + LEAK_WINDOW <= msg.length; i++) {
          expect(out.includes(msg.slice(i, i + LEAK_WINDOW))).toBe(false);
        }
      }),
      { numRuns: 200 }
    );
  });

  test('safeError maps any arbitrary string to a pattern-safe value', () => {
    fc.assert(
      fc.property(fc.oneof(messageText, fc.anything()), (value) => {
        expect(AuditLogger.safeError(value)).toMatch(ERROR_PATTERN);
      }),
      { numRuns: 200 }
    );
  });

  test('a raw message passed directly as `error` to log() is replaced, not written', () => {
    fc.assert(
      fc.property(messageText, (msg) => {
        fc.pre(!ERROR_PATTERN.test(msg));
        lines = [];
        new AuditLogger(true).log({ operation: 'fhir.read', success: false, error: msg });
        const recs = lines.filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
        expect(recs).toHaveLength(1);
        expect(recs[0].error).toMatch(ERROR_PATTERN);
        for (let i = 0; i + LEAK_WINDOW <= msg.length; i++) {
          expect(String(recs[0].error).includes(msg.slice(i, i + LEAK_WINDOW))).toBe(false);
        }
      }),
      { numRuns: 200 }
    );
  });
});
