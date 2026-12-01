import { describe, test, expect } from '@jest/globals';
import { AuditLogger } from '../security/audit-logger.js';
import { makeFhirTools, ToolCalls } from './fixtures/pipeline-harness.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';

/** Requirement 4.11 / finding M-11: search replies do not over-disclose. */

const CONNECTION = { connectionId: 'conn-meta-1' };
const UPSTREAM_NEXT = 'https://upstream.example.org/fhir?_getpages=abc&_getpagesoffset=10';

function tools(opts: { scopes: string; authorized: boolean[]; total?: number; resourceType?: string }) {
  let i = 0;
  const guard = {
    authorizeAndMaskResource: async (r: any) => {
      const ok = opts.authorized[i++];
      return ok ? { authorized: true, maskedResource: r } : { authorized: false, reason: 'blocked' };
    }
  };
  const provider = {
    search: async () => ({
      total: opts.total,
      entry: opts.authorized.map((_, n) => ({ resource: { resourceType: opts.resourceType ?? 'Patient', id: `r${n}` } })),
      link: [{ relation: 'next', url: UPSTREAM_NEXT }]
    })
  };
  const middleware = {
    processRequest: async (_c: any, args: any) => ({ allowed: true, validatedInput: args }),
    getStats: () => ({})
  };
  const identity = new StaticIdentityProvider(
    buildPrincipal('svc-meta', opts.scopes, 'configured-service-identity', 'test')
  );
  return makeFhirTools(provider, guard, new AuditLogger(false), middleware, identity);
}

async function search(t: ToolCalls, resourceType = 'Patient') {
  const res = await t.handleSearch({ resourceType }, CONNECTION);
  expect(res.isError).toBeUndefined();
  return JSON.parse(res.content[0].text);
}

describe('fhir.search reply metadata', () => {
  test('omits total when any entry was suppressed', async () => {
    const result = await search(tools({ scopes: 'system/*.read', authorized: [true, false], total: 2 }));
    expect(result.suppressedCount).toBe(1);
    expect(result).not.toHaveProperty('total');
  });

  test('keeps total when nothing was suppressed', async () => {
    const result = await search(tools({ scopes: 'system/*.read', authorized: [true, true], total: 2 }));
    expect(result.total).toBe(2);
    expect(result.suppressedCount).toBe(0);
  });

  test('never returns the upstream next link', async () => {
    for (const authorized of [[true], [false]]) {
      const t = tools({ scopes: 'system/*.read', authorized, total: 1 });
      const res = await t.handleSearch({ resourceType: 'Patient' }, CONNECTION);
      const text = res.content[0].text;
      expect(text).not.toContain(UPSTREAM_NEXT);
      expect(text).not.toContain('upstream.example.org');
      expect(JSON.parse(text)).not.toHaveProperty('nextPage');
    }
  });

  test('a RESTRICTED type without restricted scope is denied and discloses no counts', async () => {
    const t = tools({ scopes: 'system/*.read', authorized: [true, false], total: 2, resourceType: 'Coverage' });
    const res = await t.handleSearch({ resourceType: 'Coverage' }, CONNECTION);
    expect(res.isError).toBe(true);
    expect(res.content[0].text).not.toMatch(/suppressedCount|total|returned/);
  });

  test('discloses suppressedCount for a RESTRICTED type with the restricted scope', async () => {
    const t = tools({
      scopes: 'system/*.read x-restricted/*.read',
      authorized: [true, false],
      total: 2,
      resourceType: 'Coverage'
    });
    const result = await search(t, 'Coverage');
    expect(result.suppressedCount).toBe(1);
    expect(result).not.toHaveProperty('total');
  });
});
