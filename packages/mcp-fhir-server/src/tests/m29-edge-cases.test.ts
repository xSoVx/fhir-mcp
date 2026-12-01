import { describe, test, expect } from '@jest/globals';
import { makeFhirTools, makeTerminologyTools } from './fixtures/pipeline-harness.js';
import { TerminologyProvider } from '../providers/terminology-provider.js';
import { AuditLogger } from '../security/audit-logger.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';

/**
 * Finding M-29: three response-shape edge cases in the FHIR handlers.
 * One test per case. Handlers go through the security gate, so each call
 * supplies a connection argument and an identity/middleware stub, following
 * phi-fail-closed.test.ts.
 *
 * **Validates: Requirements 12.8, 12.9, 12.10, 12.11**
 */

const CONNECTION = { connectionId: 'c1' };

function fakeSecurityMiddleware() {
  return {
    processRequest: async (_ctx: any, args: any) => ({ allowed: true, validatedInput: args }),
    getStats: () => ({})
  };
}

function readerIdentity() {
  return new StaticIdentityProvider(
    buildPrincipal('svc-test', 'system/*.read', 'configured-service-identity', 'test')
  );
}

describe('M-29 edge cases', () => {
  test('12.8: terminology.expand without `contains` returns total 0', async () => {
    const provider = {
      expand: async () => ({
        resourceType: 'ValueSet',
        url: 'http://example.invalid/vs',
        expansion: { timestamp: '2024-01-01T00:00:00Z' }
      })
    };
    const tools = makeTerminologyTools(
      provider as any,
      new AuditLogger(false),
      fakeSecurityMiddleware() as any,
      readerIdentity()
    );

    const response = await tools.handleExpand({ url: 'http://example.invalid/vs' }, CONNECTION);

    // Anti-vacuity: the handler succeeded rather than returning an error.
    expect(response.isError).toBeUndefined();
    const result = JSON.parse(response.content[0].text);
    expect(result.total).toBe(0);
    expect(result.contains).toEqual([]);
  });

  test('12.9: fhir.capabilities entry without `interaction` yields an empty list', async () => {
    const provider = {
      getCapabilities: async () => ({
        fhirVersion: '4.0.1',
        format: ['json'],
        rest: [{ resource: [{ type: 'Observation' }], operation: [] }]
      })
    };
    const tools = makeFhirTools(
      provider as any,
      {} as any,
      new AuditLogger(false),
      fakeSecurityMiddleware() as any,
      readerIdentity()
    );

    const response = await tools.handleCapabilities({}, CONNECTION);

    expect(response.isError).toBeUndefined();
    const result = JSON.parse(response.content[0].text);
    expect(result.resources).toHaveLength(1);
    expect(result.resources[0].type).toBe('Observation');
    expect(result.resources[0].interactions).toEqual([]);
  });

  test('12.10: terminology.lookup returns valueBoolean false and valueInteger 0', async () => {
    const provider = new TerminologyProvider('http://fhir.invalid');
    (provider as unknown as { client: { get: () => Promise<{ data: unknown }> } }).client = {
      get: async () => ({
        data: {
          resourceType: 'Parameters',
          parameter: [
            {
              name: 'property',
              part: [{ name: 'code', valueCode: 'flag' }, { name: 'value', valueBoolean: false }]
            },
            {
              name: 'property',
              part: [{ name: 'code', valueCode: 'count' }, { name: 'value', valueInteger: 0 }]
            }
          ]
        }
      })
    };
    const tools = makeTerminologyTools(
      provider,
      new AuditLogger(false),
      fakeSecurityMiddleware() as any,
      readerIdentity()
    );

    const response = await tools.handleLookup(
      { system: 'http://example.invalid/cs', code: 'c1' },
      CONNECTION
    );

    expect(response.isError).toBeUndefined();
    const result = JSON.parse(response.content[0].text);
    expect(Object.prototype.hasOwnProperty.call(result.properties, 'flag')).toBe(true);
    expect(result.properties.flag).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(result.properties, 'count')).toBe(true);
    expect(result.properties.count).toBe(0);
  });
});
