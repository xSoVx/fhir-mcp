import { describe, test, expect } from '@jest/globals';
import { authorizeAndPrepare, GateDependencies, GateRequest } from '../tools/security-gate.js';
import { AuditLogger } from '../security/audit-logger.js';
import { SecurityMiddleware } from '../security/security-middleware.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';

function deps(scopes?: string, auditEnabled = true): GateDependencies {
  const auditLogger = new AuditLogger(false);
  return {
    identityProvider: new StaticIdentityProvider(
      scopes ? buildPrincipal('svc-test', scopes, 'configured-service-identity', 'test') : undefined
    ),
    securityMiddleware: new SecurityMiddleware({}, auditLogger),
    auditLogger,
    auditEnabled
  };
}

const create = (resourceType: string, bodyType: string): GateRequest => ({
  toolName: 'fhir.create',
  connectionId: 'conn-1',
  rawArgs: { resourceType, resource: { resourceType: bodyType, status: 'final', code: { text: 'x' } } }
});

describe('authorizeAndPrepare', () => {
  test('denies without connectionId', async () => {
    const d = await authorizeAndPrepare({ ...create('Observation', 'Observation'), connectionId: '' }, deps('system/*.write'));
    expect(d).toMatchObject({ allowed: false, reason: 'no_connection_id' });
    expect(d.traceId).toBeTruthy();
  });

  test('denies write with no principal or missing permission', async () => {
    expect((await authorizeAndPrepare(create('Observation', 'Observation'), deps())).reason).toBe('no_principal');
    expect((await authorizeAndPrepare(create('Observation', 'Observation'), deps('system/*.read'))).reason).toBe('permission_denied');
  });

  test('identity is checked before argument validation', async () => {
    const d = await authorizeAndPrepare({ ...create('Observation', 'Observation'), rawArgs: 42 }, deps());
    expect(d.reason).toBe('no_principal');
  });

  test('invalid arguments return the fixed message', async () => {
    const d = await authorizeAndPrepare({ ...create('Observation', 'Observation'), rawArgs: 42 }, deps('system/*.write'));
    expect(d).toMatchObject({ allowed: false, reason: 'invalid_arguments', message: 'Invalid arguments' });
  });

  test('rejects type mismatch and non-allow-listed types', async () => {
    const w = deps('system/*.write');
    expect((await authorizeAndPrepare(create('Patient', 'Observation'), w)).reason).toBe('resource_type_mismatch');
    expect((await authorizeAndPrepare(create('Bogus', 'Bogus'), w)).reason).toBe('resource_type_not_allowed');
  });

  test('refuses writes when audit is disabled', async () => {
    const d = await authorizeAndPrepare(create('Observation', 'Observation'), deps('system/*.write', false));
    expect(d.reason).toBe('audit_disabled');
  });

  test('restricted read needs a separate grant', async () => {
    const req: GateRequest = {
      toolName: 'fhir.read',
      connectionId: 'conn-1',
      rawArgs: { resourceType: 'Coverage', id: 'abc1' }
    };
    expect((await authorizeAndPrepare(req, deps('system/*.read'))).reason).toBe('restricted_permission_denied');
    const ok = await authorizeAndPrepare(req, deps('system/*.read x-restricted/*.read'));
    expect(ok.allowed).toBe(true);
    expect(ok.validatedInput).toEqual({ resourceType: 'Coverage', id: 'abc1' });
  });

  test('permission none tools pass through the gate without a principal', async () => {
    const d = await authorizeAndPrepare(
      { toolName: 'terminology.lookup', connectionId: 'c', rawArgs: { system: 's', code: 'c' } },
      deps()
    );
    expect(d.allowed).toBe(true);
    expect(d.validatedInput).toEqual({ system: 's', code: 'c' });
  });

  test('allowed write returns validatedInput and a traceId', async () => {
    const d = await authorizeAndPrepare(create('Observation', 'Observation'), deps('system/*.write'));
    expect(d.allowed).toBe(true);
    expect(d.traceId).toMatch(/^[A-Za-z0-9_.:-]{1,64}$/);
    expect((d.validatedInput as { resourceType: string }).resourceType).toBe('Observation');
  });
});
