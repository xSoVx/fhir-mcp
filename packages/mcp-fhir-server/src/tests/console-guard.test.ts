import { describe, test, expect, afterEach, jest } from '@jest/globals';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SecurityMiddleware } from '../security/security-middleware.js';
import { AuditLogger } from '../security/audit-logger.js';
import { PHILevel } from '../types/phi-types.js';

type Logged = { operation: string; success: boolean; metadata: Record<string, unknown> };

/**
 * Structural guard (Requirements 7.18, 7.19, 7.21, 7.22).
 *
 * Diagnostics must go through AuditLogger, whose allow-list decides what may be
 * written. A bare console.* call elsewhere bypasses that allow-list, so every
 * non-test source file is scanned and any console.* use not named below fails.
 */
const SRC = join(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * The ONLY permitted console use, by file (path relative to src, forward
 * slashes) and member. Entries are documented startup/FATAL stderr output
 * that runs before, or when, no audit sink can be relied on. Anything not
 * listed fails, including a different member in a listed file.
 */
const ALLOWED_CONSOLE: Readonly<Record<string, readonly string[]>> = {
  // The audit sink itself, and its FATAL key-configuration message. Since task
  // 16.7 the sink is its own module; the AuditLogger facade, record shaping and
  // key/chain handling write nothing (see the test below), so the allow-list
  // moved with the code and did not widen.
  'security/audit/sink.ts': ['log', 'error'],
  // Startup banner, FATAL and process-level handlers (stderr only).
  'http.ts': ['error'],
  'index.ts': ['error'],
  // Startup validation warning/FATAL written to stderr.
  'startup-config.ts': ['error']
};

function isTestFile(rel: string): boolean {
  return (
    rel.startsWith('tests/') ||
    /\.test\.[cm]?[jt]s$/.test(rel) ||
    /(^|\/)test-[^/]*\.[cm]?[jt]s$/.test(rel)
  );
}

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      out.push(...sourceFiles(full));
    } else if (/\.[cm]?[jt]s$/.test(name) && !name.endsWith('.d.ts')) {
      out.push(full);
    }
  }
  return out;
}

function stripComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function consoleUses(): Array<{ file: string; member: string }> {
  const uses: Array<{ file: string; member: string }> = [];
  for (const full of sourceFiles(SRC)) {
    const rel = relative(SRC, full).split(sep).join('/');
    if (isTestFile(rel)) continue;
    const text = stripComments(readFileSync(full, 'utf8'));
    for (const m of text.matchAll(/\bconsole\s*\.\s*(\w+)/g)) {
      uses.push({ file: rel, member: m[1] });
    }
  }
  return uses;
}

describe('console.* structural guard', () => {
  test('scans real source files', () => {
    const files = sourceFiles(SRC).filter((f) => !isTestFile(relative(SRC, f).split(sep).join('/')));
    expect(files.length).toBeGreaterThan(10);
  });

  test('no console.* outside the explicit allow-list', () => {
    const violations = consoleUses().filter(
      (u) => !(ALLOWED_CONSOLE[u.file] ?? []).includes(u.member)
    );
    expect(violations).toEqual([]);
  });

  test('rate limiter and middleware use no console at all', () => {
    const uses = consoleUses().filter(
      (u) => u.file === 'security/rate-limiter.ts' || u.file === 'security/security-middleware.ts'
    );
    expect(uses).toEqual([]);
  });

  test('the audit facade, record shaping and key/chain modules use no console', () => {
    const uses = consoleUses().filter(
      (u) =>
        u.file === 'security/audit-logger.ts' ||
        (u.file.startsWith('security/audit/') && u.file !== 'security/audit/sink.ts')
    );
    expect(uses).toEqual([]);
  });

  test('the scanner flags a console call (self-check)', () => {
    const sample = stripComments("// console.log('a')\nconsole.warn('x');");
    expect([...sample.matchAll(/\bconsole\s*\.\s*(\w+)/g)].map((m) => m[1])).toEqual(['warn']);
  });
});

describe('SecurityMiddleware flagged-but-allowed audit', () => {
  afterEach(() => {
    jest.useRealTimers();
  });

  function build(timeZone?: string) {
    const log = jest.fn(async () => undefined);
    const mw = new SecurityMiddleware(
      { enableRateLimiting: false, offHoursTimeZone: timeZone },
      { log } as unknown as AuditLogger
    );
    return { mw, log };
  }

  const ctx = {
    userId: 'principal-a',
    sessionId: 'session-a',
    operation: 'fhir.read',
    phiLevel: PHILevel.IDENTIFIABLE
  };

  test('off-hours UTC access is allowed and recorded success:true with a flag', async () => {
    jest.useFakeTimers({ now: new Date('2024-01-15T03:00:00Z') });
    const { mw, log } = build();
    const result = await mw.processRequest(ctx);
    expect(result.allowed).toBe(true);
    const flagged = (log.mock.calls.map((c) => (c as unknown[])[0]) as Logged[]).find(
      (e) => e.operation === 'security.off_hours_phi_access'
    );
    expect(flagged?.success).toBe(true);
    expect(flagged?.metadata.flag).toBe('off_hours_phi_access');
    expect(flagged?.metadata.hour).toBe(3);
  });

  test('business-hours UTC access is not flagged', async () => {
    jest.useFakeTimers({ now: new Date('2024-01-15T12:00:00Z') });
    const { mw, log } = build();
    await mw.processRequest(ctx);
    const ops = (log.mock.calls.map((c) => (c as unknown[])[0]) as Logged[]).map((e) => e.operation);
    expect(ops).not.toContain('security.off_hours_phi_access');
  });

  test('a configured time zone shifts the off-hours decision', async () => {
    // 03:00 UTC is 12:00 in Tokyo: business hours there.
    jest.useFakeTimers({ now: new Date('2024-01-15T03:00:00Z') });
    const { mw, log } = build('Asia/Tokyo');
    await mw.processRequest(ctx);
    const ops = (log.mock.calls.map((c) => (c as unknown[])[0]) as Logged[]).map((e) => e.operation);
    expect(ops).not.toContain('security.off_hours_phi_access');
  });

  test('an unknown time zone is rejected at construction', () => {
    expect(() => build('Not/AZone')).toThrow(RangeError);
  });

  test('the audit logger keeps the flag key', async () => {
    const lines: string[] = [];
    const spy = jest.spyOn(console, 'error').mockImplementation((l: unknown) => {
      lines.push(String(l));
    });
    try {
      await new AuditLogger(true).log({
        operation: 'security.off_hours_phi_access',
        success: true,
        metadata: { flag: 'off_hours_phi_access' }
      });
    } finally {
      spy.mockRestore();
    }
    expect(lines.join('\n')).toContain('"flag":"off_hours_phi_access"');
  });
});
