import { describe, test, expect } from '@jest/globals';
import {
  validateStartup,
  PHI_TRUSTED_MODE_ACK_ENV,
  PHI_MASKING_DISABLED_OPERATION,
  formatUpstreamForBanner,
  DEFAULT_FHIR_BASE_URL,
  DEFAULT_TERMINOLOGY_BASE_URL
} from '../startup-config.js';

/** Thrown by the injected exit so tests can observe the exit code. */
class ExitCalled extends Error {
  constructor(readonly code: number) {
    super('exit');
  }
}

/** Upstream baseline so PHI_MODE tests are not blocked by upstream checks. */
const DEMO = { FHIR_ALLOW_PUBLIC_DEMO: 'true' };

function harness(env: Record<string, string | undefined>) {
  const stderr: string[] = [];
  const records: Array<Record<string, unknown>> = [];
  const deps = {
    env: env as NodeJS.ProcessEnv,
    writeStderr: (m: string) => stderr.push(m),
    auditLogger: { log: (e: unknown) => void records.push(e as Record<string, unknown>) },
    exit: ((code: number) => {
      throw new ExitCalled(code);
    }) as (code: number) => never
  };
  return { deps, stderr, records };
}

describe('validateStartup (PHI_MODE)', () => {
  test('defaults to safe with no warning and no audit record', () => {
    const h = harness({ ...DEMO });
    expect(validateStartup(h.deps).phiMode).toBe('safe');
    expect(h.stderr).toHaveLength(0);
    expect(h.records).toHaveLength(0);
  });

  test('safe ignores a stray acknowledgement variable', () => {
    const h = harness({ ...DEMO, PHI_MODE: 'safe', [PHI_TRUSTED_MODE_ACK_ENV]: 'true' });
    expect(validateStartup(h.deps).phiMode).toBe('safe');
    expect(h.records).toHaveLength(0);
  });

  test.each([undefined, '', 'false', 'TRUE', '1'])(
    'trusted without acknowledgement (%p) exits 1 and writes no audit record',
    (ack) => {
      const h = harness({ ...DEMO, PHI_MODE: 'trusted', [PHI_TRUSTED_MODE_ACK_ENV]: ack });
      expect(() => validateStartup(h.deps)).toThrow(ExitCalled);
      try {
        validateStartup(h.deps);
      } catch (e) {
        expect((e as ExitCalled).code).toBe(1);
      }
      expect(h.stderr.join('\n')).toContain(PHI_TRUSTED_MODE_ACK_ENV);
      expect(h.records).toHaveLength(0);
    }
  );

  test('trusted with acknowledgement warns on stderr and writes phi_masking_disabled', () => {
    const h = harness({ ...DEMO, PHI_MODE: 'trusted', [PHI_TRUSTED_MODE_ACK_ENV]: 'true' });
    expect(validateStartup(h.deps).phiMode).toBe('trusted');
    expect(h.stderr).toHaveLength(1);
    expect(h.stderr[0]).toMatch(/DISABLED/);
    expect(h.records).toHaveLength(1);
    expect(h.records[0].operation).toBe(PHI_MASKING_DISABLED_OPERATION);
    expect(h.records[0].operation).toBe('phi_masking_disabled');
    expect(h.records[0].success).toBe(true);
  });

  test('unrecognised PHI_MODE still fails startup', () => {
    const h = harness({ ...DEMO, PHI_MODE: 'Safe' });
    expect(() => validateStartup(h.deps)).toThrow(/unrecognised mode/);
  });

  test('the audit operation survives the real AuditLogger operation filter', async () => {
    const { AuditLogger } = await import('../security/audit-logger.js');
    expect(AuditLogger.safeOperation(PHI_MASKING_DISABLED_OPERATION)).toBe(
      PHI_MASKING_DISABLED_OPERATION
    );
  });
});

describe('validateStartup (upstream configuration)', () => {
  const GOOD = { FHIR_BASE_URL: 'https://fhir.example.org/fhir' };

  function run(env: Record<string, string | undefined>) {
    const h = harness(env);
    try {
      validateStartup(h.deps);
    } catch (e) {
      if (e instanceof ExitCalled) return { code: e.code as number | undefined, stderr: h.stderr.join('\n') };
      throw e;
    }
    return { code: undefined as number | undefined, stderr: h.stderr.join('\n') };
  }

  test('valid https upstream starts and returns parsed URLs', () => {
    const cfg = validateStartup(harness({ ...GOOD }).deps);
    expect(cfg.fhirBaseUrl).toBe(GOOD.FHIR_BASE_URL);
    expect(cfg.terminologyBaseUrl).toBe(DEFAULT_TERMINOLOGY_BASE_URL);
  });

  test('unset FHIR_BASE_URL without FHIR_ALLOW_PUBLIC_DEMO exits 1', () => {
    const r = run({});
    expect(r.code).toBe(1);
    expect(r.stderr).toContain('FHIR_BASE_URL');
    expect(r.stderr).toContain('FHIR_ALLOW_PUBLIC_DEMO');
  });

  test.each(['false', 'TRUE', '1', ''])('FHIR_ALLOW_PUBLIC_DEMO=%p is not an opt-in', (v) => {
    expect(run({ FHIR_ALLOW_PUBLIC_DEMO: v }).code).toBe(1);
  });

  test('unset FHIR_BASE_URL with FHIR_ALLOW_PUBLIC_DEMO=true uses the default', () => {
    expect(validateStartup(harness({ ...DEMO }).deps).fhirBaseUrl).toBe(DEFAULT_FHIR_BASE_URL);
  });

  test('FHIR_TOKEN with an unset (default) FHIR_BASE_URL exits 1 without echoing the token', () => {
    const r = run({ ...DEMO, FHIR_TOKEN: 'placeholder-token' });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain('FHIR_TOKEN');
    expect(r.stderr).not.toContain('placeholder-token');
  });

  test('FHIR_TOKEN with an explicit default FHIR_BASE_URL exits 1', () => {
    expect(run({ FHIR_BASE_URL: `${DEFAULT_FHIR_BASE_URL}/`, FHIR_TOKEN: 'placeholder-token' }).code).toBe(1);
  });

  test('TERMINOLOGY_TOKEN with the default terminology URL exits 1', () => {
    expect(run({ ...GOOD, TERMINOLOGY_TOKEN: 'placeholder-token' }).code).toBe(1);
    expect(
      run({ ...GOOD, TERMINOLOGY_BASE_URL: DEFAULT_TERMINOLOGY_BASE_URL, TERMINOLOGY_TOKEN: 'x' }).code
    ).toBe(1);
  });

  test('tokens with custom URLs are allowed', () => {
    const cfg = validateStartup(
      harness({
        ...GOOD,
        FHIR_TOKEN: 'placeholder-token',
        TERMINOLOGY_BASE_URL: 'https://tx.example.org/r4',
        TERMINOLOGY_TOKEN: 'placeholder-token'
      }).deps
    );
    expect(cfg.terminologyBaseUrl).toBe('https://tx.example.org/r4');
  });

  test.each(['FHIR_BASE_URL', 'TERMINOLOGY_BASE_URL'])('%s that is not a URL exits 1', (name) => {
    const r = run({ ...GOOD, [name]: 'not a url' });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain(name);
  });

  test('non-http(s) scheme exits 1', () => {
    expect(run({ FHIR_BASE_URL: 'ftp://fhir.example.org/fhir' }).code).toBe(1);
  });

  test.each(['FHIR_BASE_URL', 'TERMINOLOGY_BASE_URL'])('http: on a non-loopback host exits 1 for %s', (name) => {
    const r = run({ ...GOOD, [name]: 'http://fhir.example.org/fhir' });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain('ALLOW_INSECURE_UPSTREAM');
  });

  test('ALLOW_INSECURE_UPSTREAM=true permits http: on a non-loopback host', () => {
    const cfg = validateStartup(
      harness({ FHIR_BASE_URL: 'http://fhir.example.org/fhir', ALLOW_INSECURE_UPSTREAM: 'true' }).deps
    );
    expect(cfg.fhirBaseUrl).toBe('http://fhir.example.org/fhir');
  });

  test.each(['http://localhost:8080/fhir', 'http://127.0.0.1:8080/fhir', 'http://[::1]:8080/fhir'])(
    'http: on loopback %s needs no opt-in',
    (url) => {
      expect(validateStartup(harness({ FHIR_BASE_URL: url }).deps).fhirBaseUrl).toBe(url);
    }
  );

  test.each([
    'https://svcuser:svcpass@fhir.example.org/fhir',
    'https://svcuser@fhir.example.org/fhir',
    'http://:svcpass@localhost:8080/fhir'
  ])('embedded credentials in %s exit 1 without echoing them', (url) => {
    const r = run({ FHIR_BASE_URL: url });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain('FHIR_BASE_URL');
    expect(r.stderr).not.toContain('svcpass');
    expect(r.stderr).not.toContain('svcuser');
  });

  test('embedded credentials in TERMINOLOGY_BASE_URL exit 1', () => {
    expect(run({ ...GOOD, TERMINOLOGY_BASE_URL: 'https://svcuser:svcpass@tx.example.org/r4' }).code).toBe(1);
  });

  test('banner helper prints origin plus pathname only', () => {
    expect(formatUpstreamForBanner('https://fhir.example.org:8443/fhir/?q=1#frag')).toBe(
      'https://fhir.example.org:8443/fhir/'
    );
    expect(formatUpstreamForBanner('https://svcuser:svcpass@fhir.example.org/fhir')).toBe(
      'https://fhir.example.org/fhir'
    );
    expect(formatUpstreamForBanner('garbage')).toBe('(invalid URL)');
  });
});
