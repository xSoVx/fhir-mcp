import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import fc from 'fast-check';
import { AuditLogger } from '../security/audit-logger.js';
import { makeFhirTools, ToolCalls } from './fixtures/pipeline-harness.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';

/**
 * Feature: mcp-registry-publish-remediation, Property 14:
 * One request's audit records always share one traceId and one userId.
 *
 * **Validates: Requirements 7.1, 7.2, 7.3**
 *
 * The real pipeline runner (gate, reply shaping, audit emission) and the real
 * AuditLogger run against a stub provider. Records are grouped by traceId; each request must own exactly one
 * group, and each group must carry exactly one userId and one sessionId.
 * All generated values are synthetic placeholders.
 */

const middleware = {
  processRequest: async (_c: unknown, args: unknown) => ({ allowed: true, validatedInput: args }),
  getStats: () => ({})
};

let lines: string[];

function records(): Array<Record<string, any>> {
  return lines.map(l => JSON.parse(l));
}

function groupByTrace(recs: Array<Record<string, any>>): Map<string, Array<Record<string, any>>> {
  const groups = new Map<string, Array<Record<string, any>>>();
  for (const r of recs) {
    expect(typeof r.traceId).toBe('string');
    const g = groups.get(r.traceId) ?? [];
    g.push(r);
    groups.set(r.traceId, g);
  }
  return groups;
}

beforeEach(() => {
  lines = [];
  jest.spyOn(console, 'error').mockImplementation(((line: unknown) => {
    if (typeof line === 'string' && line.startsWith('{')) lines.push(line);
  }) as never);
});

afterEach(() => {
  jest.restoreAllMocks();
});

const principalIdArb = fc
  .stringMatching(/^[a-z0-9]{3,12}$/)
  .map(s => `svc-${s}`);
const resourceTypeArb = fc.constantFrom('Observation', 'Condition', 'Encounter', 'Procedure');
const resourceIdArb = fc.stringMatching(/^[a-z0-9]{1,16}$/);

function makeTools(principalId: string, provider: unknown, guard: unknown): ToolCalls {
  const identity = new StaticIdentityProvider(
    buildPrincipal(principalId, 'system/*.read system/*.write', 'configured-service-identity', 'test')
  );
  return makeFhirTools(provider, guard, new AuditLogger(true), middleware, identity);
}

const guardAllow = {
  authorizeAndMaskResource: async (r: unknown) => ({ authorized: true, maskedResource: r })
};

describe('Property 14: per-request audit correlation', () => {
  test('create-then-update: each request has one traceId and one userId; traces differ', async () => {
    await fc.assert(
      fc.asyncProperty(principalIdArb, resourceTypeArb, resourceIdArb, async (pid, type, id) => {
        lines = [];
        const provider = {
          create: async () => ({ id, meta: { versionId: '1' } }),
          update: async () => ({ id, meta: { versionId: '2' } })
        };
        const tools = makeTools(pid, provider, guardAllow);
        const conn = { connectionId: `conn-${pid}` };
        const body = { resourceType: type, status: 'final', code: { text: 'x' } };

        const c = await tools.handleCreate({ resourceType: type, resource: body }, conn);
        const u = await tools.handleUpdate({ resourceType: type, id, resource: body }, conn);
        expect(c.isError).toBeUndefined();
        expect(u.isError).toBeUndefined();

        const groups = groupByTrace(records());
        // One request, one trace: exactly two requests, exactly two traces.
        expect(groups.size).toBe(2);
        for (const g of groups.values()) {
          expect(new Set(g.map(r => r.userId))).toEqual(new Set([pid]));
          expect(new Set(g.map(r => r.sessionId))).toEqual(new Set([conn.connectionId]));
        }
        const ops = [...groups.values()].map(g => g.map(r => r.operation).sort().join(','));
        expect(ops.sort()).toEqual(['fhir.create', 'fhir.update']);
      }),
      { numRuns: 50 }
    );
  });

  test('a request emitting several records shares one traceId and one userId', async () => {
    await fc.assert(
      fc.asyncProperty(
        principalIdArb,
        fc.array(fc.boolean(), { minLength: 1, maxLength: 6 }),
        async (pid, failFlags) => {
          lines = [];
          const provider = {
            search: async () => ({
              entry: failFlags.map((_, i) => ({ resource: { resourceType: 'Patient', id: `p${i}` } }))
            })
          };
          let n = 0;
          const guard = {
            authorizeAndMaskResource: async (r: unknown) => {
              if (failFlags[n++]) throw new TypeError('synthetic-failure');
              return { authorized: true, maskedResource: r };
            }
          };
          const tools = makeTools(pid, provider, guard);
          const conn = { connectionId: `conn-${pid}` };

          const res = await tools.handleSearch({ resourceType: 'Patient' }, conn);
          expect(res.isError).toBeUndefined();

          const recs = records();
          const failures = failFlags.filter(Boolean).length;
          expect(recs.filter(r => r.operation === 'phi.masking_failure')).toHaveLength(failures);
          expect(recs.filter(r => r.operation === 'fhir.search')).toHaveLength(1);
          expect(new Set(recs.map(r => r.traceId)).size).toBe(1);
          expect(new Set(recs.map(r => r.userId))).toEqual(new Set([pid]));
          expect(new Set(recs.map(r => r.sessionId))).toEqual(new Set([conn.connectionId]));
        }
      ),
      { numRuns: 50 }
    );
  });

  test('interleaved requests from different principals never mix traceId or userId', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.uniqueArray(principalIdArb, { minLength: 2, maxLength: 4 }),
        resourceTypeArb,
        resourceIdArb,
        async (pids, type, id) => {
          lines = [];
          const provider = {
            create: async () => ({ id, meta: { versionId: '1' } }),
            update: async () => ({ id, meta: { versionId: '2' } })
          };
          const body = { resourceType: type, status: 'final', code: { text: 'x' } };
          await Promise.all(
            pids.map(async pid => {
              const tools = makeTools(pid, provider, guardAllow);
              const conn = { connectionId: `conn-${pid}` };
              await tools.handleCreate({ resourceType: type, resource: body }, conn);
              await tools.handleUpdate({ resourceType: type, id, resource: body }, conn);
            })
          );

          const groups = groupByTrace(records());
          expect(groups.size).toBe(pids.length * 2);
          for (const g of groups.values()) {
            expect(g).toHaveLength(1);
            expect(pids).toContain(g[0].userId);
            expect(g[0].sessionId).toBe(`conn-${g[0].userId}`);
          }
        }
      ),
      { numRuns: 30 }
    );
  });
});
