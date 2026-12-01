import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import fc from 'fast-check';
import { AuditLogger } from '../security/audit-logger.js';
import { buildPrincipal, StaticIdentityProvider, ANONYMOUS_IDENTITY_PROVIDER } from '../security/identity.js';
import { SecurityMiddleware } from '../security/security-middleware.js';
import {
  ACCESS_DENIED_MESSAGE,
  CLIENT_MESSAGE,
  DENIAL_CLASS,
  DENIAL_REASONS,
  DenialReason,
  INVALID_ARGUMENTS_MESSAGE,
  RATE_LIMIT_MESSAGE,
  assertNever,
  clientMessageFor
} from '../security/denial-reasons.js';
import { makeRunner } from './fixtures/pipeline-harness.js';

/**
 * Task 16.5 (design finding F10): typed denial reasons.
 * Every value here is an obvious placeholder.
 */

const CONNECTION = { connectionId: 'conn-denial-1' };
const READ_ONLY = 'system/*.read';

const identityFor = (scopes?: string) =>
  scopes === undefined
    ? ANONYMOUS_IDENTITY_PROVIDER
    : new StaticIdentityProvider(buildPrincipal('svc-denial', scopes, 'configured-service-identity', 'test'));

const throttling = (reason: string) => ({
  processRequest: async () => ({ allowed: false, reason }),
  getStats: () => ({})
});

let lines: string[];
beforeEach(() => {
  lines = [];
  jest.spyOn(console, 'error').mockImplementation(((line: unknown) => {
    if (typeof line === 'string' && line.startsWith('{')) lines.push(line);
  }) as never);
});
afterEach(() => {
  jest.restoreAllMocks();
});

const records = () => lines.map(l => JSON.parse(l) as { operation: string; metadata?: { reason?: string } });

/** Compile-time exhaustive: a reason added to the union without a case here does not build. */
function classOf(reason: DenialReason): 'access' | 'invalid' | 'rate_limit' {
  switch (reason) {
    case 'no_connection_id':
    case 'unknown_tool':
    case 'no_principal':
    case 'permission_denied':
    case 'restricted_permission_denied':
    case 'audit_disabled':
    case 'ip_blocked':
    case 'compliance_violation':
    case 'security_check_failed':
    case 'phi_denied':
    case 'gate_error':
      return 'access';
    case 'invalid_arguments':
    case 'resource_type_missing':
    case 'resource_type_mismatch':
    case 'resource_type_not_allowed':
      return 'invalid';
    case 'rate_limited':
    case 'suspicious_activity':
      return 'rate_limit';
    default:
      return assertNever(reason);
  }
}

describe('one exhaustive reason -> text mapping', () => {
  test('the table agrees with the compile-time exhaustive switch for every reason', () => {
    for (const reason of DENIAL_REASONS) {
      expect(DENIAL_CLASS[reason]).toBe(classOf(reason));
    }
    expect(Object.keys(DENIAL_CLASS).sort()).toEqual([...DENIAL_REASONS].sort());
  });

  test('fixed texts', () => {
    expect(ACCESS_DENIED_MESSAGE).toBe('Access denied');
    expect(INVALID_ARGUMENTS_MESSAGE).toBe('Invalid arguments');
    expect(RATE_LIMIT_MESSAGE).toBe('Rate limit exceeded, retry later');
    expect(clientMessageFor('phi_denied', true)).toBe('Access denied');
    expect(clientMessageFor('invalid_arguments', true)).toBe('Invalid arguments');
    expect(clientMessageFor('ip_blocked', true)).toBe('Access denied');
  });

  test('permission_mismatch is not a reason', () => {
    expect((DENIAL_REASONS as readonly string[]).includes('permission_mismatch')).toBe(false);
  });

  test('assertNever throws if it is ever reached', () => {
    expect(() => assertNever('x' as never)).toThrow('Unhandled denial member');
  });

  test('only an admitted caller can be told the rate-limit text', () => {
    for (const reason of DENIAL_REASONS) {
      expect(clientMessageFor(reason, false)).not.toBe(CLIENT_MESSAGE.rate_limit);
      const admitted = clientMessageFor(reason, true);
      expect(admitted === RATE_LIMIT_MESSAGE).toBe(DENIAL_CLASS[reason] === 'rate_limit');
    }
  });
});

describe('ordering: throttling cannot probe grants', () => {
  test.each(['rate_limited', 'suspicious_activity'])(
    '%s: unauthenticated => Access denied, authenticated => rate-limit text',
    async reason => {
      const anon = makeRunner({ fhir: {}, audit: new AuditLogger(true), middleware: throttling(reason), identity: identityFor() });
      // fhir.capabilities needs no permission, so an anonymous caller reaches the limiter stage.
      const a = await anon.run('fhir.capabilities', {}, CONNECTION);
      expect(a).toEqual({ content: [{ type: 'text', text: 'Access denied' }], isError: true });

      const authed = makeRunner({ fhir: {}, audit: new AuditLogger(true), middleware: throttling(reason), identity: identityFor(READ_ONLY) });
      const b = await authed.run('fhir.capabilities', {}, CONNECTION);
      expect(b).toEqual({ content: [{ type: 'text', text: RATE_LIMIT_MESSAGE }], isError: true });
    }
  );

  test('an authenticated caller without the grant gets Access denied even while throttled', async () => {
    const runner = makeRunner({ fhir: {}, audit: new AuditLogger(true), middleware: throttling('rate_limited'), identity: identityFor(READ_ONLY) });
    const r = await runner.run('fhir.create', { resourceType: 'Observation', resource: { resourceType: 'Observation' } }, CONNECTION);
    expect(r.content[0].text).toBe('Access denied');
  });

  test('an unauthenticated caller who needs a permission is refused before the limiter', async () => {
    const runner = makeRunner({ fhir: {}, audit: new AuditLogger(true), middleware: throttling('rate_limited'), identity: identityFor() });
    const r = await runner.run('fhir.search', { resourceType: 'Patient' }, CONNECTION);
    expect(r.content[0].text).toBe('Access denied');
  });

  test('a manual IP block does not promise a retry', async () => {
    const runner = makeRunner({ fhir: {}, audit: new AuditLogger(true), middleware: throttling('ip_blocked'), identity: identityFor(READ_ONLY) });
    const r = await runner.run('fhir.capabilities', {}, CONNECTION);
    expect(r.content[0].text).toBe('Access denied');
  });

  test('a limiter result with no reason fails closed as Access denied', async () => {
    const mw = { processRequest: async () => ({ allowed: false }), getStats: () => ({}) };
    const runner = makeRunner({ fhir: {}, audit: new AuditLogger(true), middleware: mw, identity: identityFor(READ_ONLY) });
    const r = await runner.run('fhir.capabilities', {}, CONNECTION);
    expect(r.content[0].text).toBe('Access denied');
    expect(records().find(x => x.operation === 'security.gate_denied')?.metadata?.reason).toBe('security_check_failed');
  });
});

describe('no echo', () => {
  test('the throttle text is identical whatever the tool, resource type or arguments', async () => {
    const runner = makeRunner({ fhir: {}, audit: new AuditLogger(true), middleware: throttling('rate_limited'), identity: identityFor(READ_ONLY) });
    const texts = new Set<string>();
    const calls: Array<[string, unknown]> = [
      ['fhir.capabilities', {}],
      ['fhir.search', { resourceType: 'Patient', params: { name: 'marker-alpha' } }],
      ['fhir.read', { resourceType: 'Observation', id: 'marker-beta' }]
    ];
    for (const [tool, args] of calls) {
      const r = await runner.run(tool, args, CONNECTION);
      texts.add(r.content[0].text);
    }
    expect([...texts]).toEqual([RATE_LIMIT_MESSAGE]);
  });

  test('property: the client text is one of three fixed strings for any reason and any admission', () => {
    fc.assert(
      fc.property(fc.constantFrom(...DENIAL_REASONS), fc.boolean(), (reason, admitted) => {
        expect([ACCESS_DENIED_MESSAGE, INVALID_ARGUMENTS_MESSAGE, RATE_LIMIT_MESSAGE]).toContain(clientMessageFor(reason, admitted));
      })
    );
  });

  test('a real burst on one connection gets the fixed text with no counter, retry number or key', async () => {
    const audit = new AuditLogger(true);
    const middleware = new SecurityMiddleware({ healthcareCompliant: false, enableAuditLogging: false }, audit);
    const fhir = { search: async () => ({ resourceType: 'Bundle', entry: [] }) };
    const guard = { authorizeAndMaskResource: async (r: unknown) => ({ authorized: true, maskedResource: r }) };
    const runner = makeRunner({ fhir, guard, audit, middleware, identity: identityFor(READ_ONLY) });
    try {
      const texts: string[] = [];
      for (let i = 0; i < 15; i++) {
        const r = await runner.run('fhir.search', { resourceType: 'Patient' }, CONNECTION);
        if (r.isError) texts.push(r.content[0].text);
      }
      expect(texts.length).toBeGreaterThan(0);
      for (const t of texts) {
        expect(t).toBe(RATE_LIMIT_MESSAGE);
        expect(t).not.toMatch(/\d/);
        expect(t).not.toContain(CONNECTION.connectionId);
      }
    } finally {
      middleware.reset();
    }
  });
});

describe('the audit record carries the reason code', () => {
  test.each([
    ['rate_limited', true, RATE_LIMIT_MESSAGE],
    ['suspicious_activity', true, RATE_LIMIT_MESSAGE],
    ['rate_limited', false, ACCESS_DENIED_MESSAGE],
    ['ip_blocked', true, ACCESS_DENIED_MESSAGE]
  ])('%s (admitted=%s) is audited by code and replied with the fixed text', async (reason, admitted, text) => {
    const runner = makeRunner({
      fhir: {},
      audit: new AuditLogger(true),
      middleware: throttling(reason as string),
      identity: identityFor(admitted ? READ_ONLY : undefined)
    });
    const r = await runner.run('fhir.capabilities', {}, CONNECTION);
    expect(r.content[0].text).toBe(text);
    const denial = records().find(x => x.operation === 'security.gate_denied');
    expect(denial?.metadata?.reason).toBe(reason);
  });
});
