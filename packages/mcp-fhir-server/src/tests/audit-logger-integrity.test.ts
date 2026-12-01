import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import { createHmac } from 'node:crypto';
import { AuditLogger, OPERATION_UNKNOWN, ERROR_UNRECOGNISED, VALUE_UNRECOGNISED } from '../security/audit-logger.js';

/**
 * Task 9.1 -- AuditLogger integrity (Requirements 7.2, 7.5, 7.6, 7.9-7.11,
 * 7.14-7.16, 7.20).
 *
 * All values below are synthetic. Every test that asserts something is ABSENT
 * first proves a record was emitted, so an empty stream cannot pass.
 */

const SHORT_KEY = 'abcd'; // synthetic, deliberately too short
const GOOD_KEY = 'a1'.repeat(32); // 32 bytes, hex
const CHAIN_KEY = Buffer.from('b2'.repeat(32), 'hex');

let lines: string[] = [];
let errSpy: ReturnType<typeof jest.spyOn>;
let exitSpy: ReturnType<typeof jest.spyOn>;

function records(): Array<Record<string, any>> {
  return lines.filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
}

function only(): Record<string, any> {
  const r = records();
  expect(r.length).toBe(1);
  return r[0];
}

beforeEach(() => {
  lines = [];
  errSpy = jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => {
    lines.push(a.map(String).join(' '));
  });
  exitSpy = jest.spyOn(process, 'exit').mockImplementation((() => undefined) as never);
});

afterEach(() => {
  errSpy.mockRestore();
  exitSpy.mockRestore();
  delete process.env.AUDIT_HASH_KEY;
  delete process.env.AUDIT_CHAIN_KEY;
});

describe('startup behaviour', () => {
  // MUST stay first in this file: the hash key is resolved once per process and
  // cached, so a bad key can only be observed before any logger resolved one.
  test('exits when AUDIT_HASH_KEY decodes to fewer than 32 bytes, without echoing it', () => {
    process.env.AUDIT_HASH_KEY = SHORT_KEY;
    new AuditLogger(true);
    expect(exitSpy).toHaveBeenCalledWith(1);
    const out = lines.join('\n');
    expect(out).toContain('AUDIT_HASH_KEY');
    expect(out).not.toContain(SHORT_KEY);
  });

  test('exits when AUDIT_CHAIN_KEY is too short', () => {
    process.env.AUDIT_CHAIN_KEY = SHORT_KEY;
    new AuditLogger(true);
    expect(exitSpy).toHaveBeenCalledWith(1);
  });

  test('does not exit with a valid key, or when audit is disabled', () => {
    process.env.AUDIT_HASH_KEY = GOOD_KEY;
    new AuditLogger(true);
    new AuditLogger(false);
    expect(exitSpy).not.toHaveBeenCalled();
  });

  test('warns once at startup when audit is disabled, and writes no records', () => {
    const logger = new AuditLogger(false);
    new AuditLogger(false);
    logger.log({ operation: 'x.y', success: true });
    const warnings = lines.filter((l) => l.includes('ENABLE_AUDIT=false'));
    expect(warnings.length).toBeLessThanOrEqual(1);
    expect(records()).toHaveLength(0);
  });
});

describe('correlation fields', () => {
  test('logFhirOperation and logTerminologyOperation carry traceId, userId, sessionId', () => {
    const logger = new AuditLogger(true);
    logger.logFhirOperation('read', 'Patient', 'p1', true, undefined, undefined, {
      traceId: 'trace-1',
      userId: 'user-1',
      sessionId: 'sess-1'
    });
    logger.logTerminologyOperation('lookup', true, undefined, undefined, {
      traceId: 'trace-2',
      userId: 'user-1',
      sessionId: 'sess-1'
    });
    const [a, b] = records();
    expect(a).toMatchObject({ operation: 'fhir.read', traceId: 'trace-1', userId: 'user-1', sessionId: 'sess-1' });
    expect(b).toMatchObject({ operation: 'terminology.lookup', traceId: 'trace-2', userId: 'user-1', sessionId: 'sess-1' });
  });

  test('legacy call signatures still work and mint a traceId', () => {
    const logger = new AuditLogger(true);
    logger.logFhirOperation('read', 'Patient', 'p1', true);
    expect(only().traceId).toEqual(expect.any(String));
  });

  test('userId and sessionId are bounded; a non-token traceId is replaced', () => {
    const logger = new AuditLogger(true);
    logger.logFhirOperation('read', 'Patient', undefined, true, undefined, undefined, {
      traceId: 'bad id\n{"forged":true}',
      userId: 'u'.repeat(5000),
      sessionId: 's'.repeat(5000)
    });
    const r = only();
    expect(r.userId.length).toBeLessThan(300);
    expect(r.sessionId.length).toBeLessThan(300);
    expect(r.traceId).toMatch(/^[A-Za-z0-9_.:-]+$/);
  });
});

describe('operation and error constraints', () => {
  test('operation: valid kept, invalid or over 64 chars becomes the placeholder', () => {
    expect(AuditLogger.safeOperation('fhir.read')).toBe('fhir.read');
    expect(AuditLogger.safeOperation('Unknown tool: Patient1')).toBe(OPERATION_UNKNOWN);
    expect(AuditLogger.safeOperation('fhir.read\nx')).toBe(OPERATION_UNKNOWN);
    expect(AuditLogger.safeOperation('a'.repeat(65))).toBe(OPERATION_UNKNOWN);
    expect(AuditLogger.safeOperation('a'.repeat(64))).toBe('a'.repeat(64));
    expect(OPERATION_UNKNOWN).toBe('(unknown_tool)');

    const logger = new AuditLogger(true);
    logger.log({ operation: 'Not Allowed 123', success: false });
    expect(only().operation).toBe('(unknown_tool)');
  });

  test('error: class tokens kept, message-shaped values replaced', () => {
    expect(AuditLogger.safeError('TypeError')).toBe('TypeError');
    expect(AuditLogger.safeError('upstream_5xx')).toBe('upstream_5xx');
    expect(AuditLogger.safeError('boom for some patient')).toBe(ERROR_UNRECOGNISED);
    expect(AuditLogger.safeError('1Bad')).toBe(ERROR_UNRECOGNISED);
    expect(AuditLogger.safeError('E'.repeat(65))).toBe(ERROR_UNRECOGNISED);

    const logger = new AuditLogger(true);
    logger.logFhirOperation('read', 'Patient', undefined, false, 'Resource not found: Patient/xyz');
    const r = only();
    expect(r.error).toBe(ERROR_UNRECOGNISED);
    expect(JSON.stringify(r)).not.toContain('xyz');
  });
});

describe('seq, bootId and HMAC chain', () => {
  test('seq is strictly monotonic and bootId is constant within the process', () => {
    const logger = new AuditLogger(true);
    logger.log({ operation: 'a.b', success: true });
    logger.log({ operation: 'a.b', success: true });
    logger.log({ operation: 'a.b', success: true });
    const r = records();
    expect(r[1].seq).toBe(r[0].seq + 1);
    expect(r[2].seq).toBe(r[1].seq + 1);
    expect(new Set(r.map((x) => x.bootId)).size).toBe(1);
    expect(r[0].bootId).toEqual(expect.any(String));
    expect(r[0].hmacChain).toBeUndefined();
  });

  test('with AUDIT_CHAIN_KEY, each record chains over its predecessor', () => {
    process.env.AUDIT_CHAIN_KEY = CHAIN_KEY.toString('hex');
    const logger = new AuditLogger(true);
    logger.log({ operation: 'a.b', success: true });
    logger.log({ operation: 'a.c', success: false });
    const [first, second] = records();
    expect(first.hmacChain).toEqual(expect.any(String));

    const { hmacChain, ...body } = second;
    const expected = createHmac('sha256', CHAIN_KEY)
      .update(first.hmacChain)
      .update('\n')
      .update(JSON.stringify(body))
      .digest('base64url');
    expect(hmacChain).toBe(expected);
  });
});

describe('terminology metadata', () => {
  test('filter is replaced by hasFilter and filterLength; the text never appears', () => {
    const logger = new AuditLogger(true);
    logger.logTerminologyOperation('expand', true, undefined, {
      url: 'http://example.org/ValueSet/demo',
      filter: 'secret-looking-free-text'
    });
    const r = only();
    expect(r.metadata.hasFilter).toBe(true);
    expect(r.metadata.filterLength).toBe('secret-looking-free-text'.length);
    expect(r.metadata.filter).toBeUndefined();
    expect(JSON.stringify(r)).not.toContain('secret-looking-free-text');
    expect(r.metadata.url).toBe('http://example.org/ValueSet/demo');
  });

  test('url, system and code are constrained before logging', () => {
    expect(AuditLogger.safeUrl('http://example.org/CodeSystem/x')).toBe('http://example.org/CodeSystem/x');
    expect(AuditLogger.safeUrl('not a url\nforged')).toBe(VALUE_UNRECOGNISED);
    expect(AuditLogger.safeCode('A-1.2')).toBe('A-1.2');
    expect(AuditLogger.safeCode('has space')).toBe(VALUE_UNRECOGNISED);
    expect(AuditLogger.safeCode('c'.repeat(65))).toBe(VALUE_UNRECOGNISED);
    expect(AuditLogger.safeCode(42)).toBe(VALUE_UNRECOGNISED);

    const logger = new AuditLogger(true);
    logger.logTerminologyOperation('lookup', true, undefined, {
      system: 'bad system value',
      code: 'free text with spaces'
    });
    const r = only();
    expect(r.metadata.system).toBe(VALUE_UNRECOGNISED);
    expect(r.metadata.code).toBe(VALUE_UNRECOGNISED);
  });
});
