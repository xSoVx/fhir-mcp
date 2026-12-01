import { describe, test, expect } from '@jest/globals';
import fc from 'fast-check';
import { AuditLogger } from '../security/audit-logger.js';
import { makeFhirTools } from './fixtures/pipeline-harness.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';

/**
 * Feature: mcp-registry-publish-remediation
 * Property 6: Search replies never over-disclose suppressed-result metadata.
 *
 * **Validates: Requirements 4.11**
 *
 * All inputs are generated or are obvious placeholders; no identifiers,
 * phone-shaped or credential-shaped values are used.
 */

const CONNECTION = { connectionId: 'conn-prop-6' };
const BASE_SCOPE = 'system/*.read';
const RESTRICTED_SCOPE = 'system/*.read x-restricted/*.read';

function buildTools(opts: {
  scopes: string;
  suppressed: boolean[];
  total: number | undefined;
  resourceType: string;
  nextUrl: string;
}) {
  let i = 0;
  const guard = {
    authorizeAndMaskResource: async (r: any) => {
      const hide = opts.suppressed[i++];
      return hide ? { authorized: false, reason: 'blocked' } : { authorized: true, maskedResource: r };
    }
  };
  const provider = {
    search: async () => ({
      total: opts.total,
      entry: opts.suppressed.map((_, n) => ({ resource: { resourceType: opts.resourceType, id: `r${n}` } })),
      link: [{ relation: 'next', url: opts.nextUrl }]
    })
  };
  const middleware = {
    processRequest: async (_c: any, args: any) => ({ allowed: true, validatedInput: args }),
    getStats: () => ({})
  };
  const identity = new StaticIdentityProvider(
    buildPrincipal('svc-prop-6', opts.scopes, 'configured-service-identity', 'test')
  );
  return makeFhirTools(provider, guard, new AuditLogger(false), middleware, identity);
}

const nextUrlArb = fc
  .tuple(fc.stringMatching(/^[a-z]{3,10}$/), fc.stringMatching(/^[a-z]{3,10}$/), fc.nat(50))
  .map(([host, token, offset]) => `https://${host}.upstream.example.org/fhir?_getpages=${token}&_getpagesoffset=${offset}`);

describe('Property 6: search reply metadata never over-discloses', () => {
  test('total, next link and suppressedCount obey suppression and scope rules', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.boolean(), { minLength: 0, maxLength: 8 }),
        fc.option(fc.nat(1000), { nil: undefined }),
        fc.constantFrom('Patient', 'Observation', 'Coverage'),
        fc.boolean(),
        nextUrlArb,
        async (suppressed, total, resourceType, hasRestrictedScope, nextUrl) => {
          const t = buildTools({
            scopes: hasRestrictedScope ? RESTRICTED_SCOPE : BASE_SCOPE,
            suppressed,
            total,
            resourceType,
            nextUrl
          });
          const res = await t.handleSearch({ resourceType }, CONNECTION);
          const text: string = res.content[0].text;

          // Raw upstream next link / host is never returned, in any outcome.
          expect(text).not.toContain(nextUrl);
          expect(text).not.toContain('upstream.example.org');

          const restrictedType = resourceType === 'Coverage';
          if (restrictedType && !hasRestrictedScope) {
            // Denied: no counts of any kind are disclosed.
            expect(res.isError).toBe(true);
            expect(text).not.toMatch(/suppressedCount|total|returned/);
            return;
          }

          expect(res.isError).toBeUndefined();
          const reply = JSON.parse(text);
          const suppressedCount = suppressed.filter(Boolean).length;

          if (suppressedCount > 0) {
            expect(reply).not.toHaveProperty('total');
          } else if (total !== undefined) {
            expect(reply.total).toBe(total);
          }
          expect(reply).not.toHaveProperty('nextPage');
          expect(reply).not.toHaveProperty('link');
          // Scope allows the requested type here, so the count is disclosed accurately.
          expect(reply.suppressedCount).toBe(suppressedCount);
          expect(reply.returned).toBe(suppressed.length - suppressedCount);
        }
      ),
      { numRuns: 100 }
    );
  });
});
