import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import { AuditLogger } from '../security/audit-logger.js';
import { PhiGuard } from '../security/phi-guard.js';
import { SecurityMiddleware } from '../security/security-middleware.js';
import { makeFhirTools, makeTerminologyTools } from './fixtures/pipeline-harness.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';
import { CANARY, CANARY_FORMS, CANARY_NUMERIC_ENTITIES } from './fixtures/canary.js';

/**
 * Feature: mcp-registry-publish-remediation, task 6.2
 * Requirements 9.7, 9.8 (findings H-13, B-3, M-11, M-33).
 *
 * Response-path and handler-level suites. Nothing in the security chain is
 * replaced: the real PhiGuard, SecurityMiddleware and AuditLogger run, and
 * only the upstream Provider is a stub. The Canary is planted where a
 * NONE_Level_Type resource can carry it, in a terminology.expand reply and in
 * a search whose bundle has `total` and `next`.
 *
 * Every assertion over the reply and over the audit output runs against ALL
 * Canary forms (plaintext, character references, base64). Each leak assertion
 * is paired with a positive assertion that the reply is non-empty, so a deny
 * path cannot make an absence check pass vacuously.
 */

const CONNECTION = { connectionId: 'conn-resp-1' };
const PRINCIPAL_ID = 'svc-resp';

let lines: string[];

function auditRecords(): Array<Record<string, any>> {
  return lines.map(l => JSON.parse(l));
}

function leaksIn(text: string): string[] {
  return CANARY_FORMS.filter(f => text.includes(f.value)).map(f => f.label);
}

function identity(scopes = 'system/*.read system/*.write') {
  return new StaticIdentityProvider(
    buildPrincipal(PRINCIPAL_ID, scopes, 'configured-service-identity', 'test')
  );
}

function realChain(scopes?: string) {
  const audit = new AuditLogger(true);
  const guard = new PhiGuard({ mode: 'safe', maskFields: [], removeFields: [] }, audit);
  const middleware = new SecurityMiddleware({ healthcareCompliant: true }, audit);
  return { audit, guard, middleware, identity: identity(scopes) };
}

beforeEach(() => {
  lines = [];
  jest.spyOn(console, 'error').mockImplementation(((line: unknown) => {
    if (typeof line === 'string' && line.startsWith('{')) lines.push(line);
  }) as never);
  jest.spyOn(console, 'warn').mockImplementation((() => undefined) as never);
  jest.spyOn(console, 'log').mockImplementation((() => undefined) as never);
});

afterEach(() => {
  jest.restoreAllMocks();
});

/** A ValueSet (NONE level) with the Canary in every non-code carrier. */
function noneLevelValueSet(id: string): Record<string, unknown> {
  return {
    resourceType: 'ValueSet',
    id,
    url: 'http://example.org/vs/demo',
    status: 'active',
    text: {
      status: 'generated',
      div: `<div xmlns="http://www.w3.org/1999/xhtml">note ${CANARY} ${CANARY_NUMERIC_ENTITIES}</div>`
    },
    contained: [
      { resourceType: 'Patient', id: 'p1', identifier: [{ system: 'http://example.org/ids', value: CANARY }] }
    ],
    extension: [{ url: 'http://example.org/ext/note', valueString: `free text ${CANARY}` }],
    description: `Description mentioning ${CANARY}`,
    publisher: { reference: 'Organization/o1', identifier: { value: CANARY }, display: CANARY }
  };
}

describe('response path: NONE_Level_Type carriers through real guard, middleware and audit', () => {
  test('fhir.read of a ValueSet never returns the Canary and the audit record is clean', async () => {
    const { audit, guard, middleware, identity: idp } = realChain();
    const provider = { read: jest.fn(async () => noneLevelValueSet('vs-1')) };
    const tools = makeFhirTools(provider as any, guard, audit, middleware, idp);

    const res = await tools.handleRead({ resourceType: 'ValueSet', id: 'vs-1' }, CONNECTION);

    expect(res.isError).toBeUndefined();
    expect(JSON.parse(res.content[0].text).resource.resourceType).toBe('ValueSet');
    expect(leaksIn(res.content[0].text)).toEqual([]);

    const ops = auditRecords().filter(r => r.operation === 'fhir.read');
    expect(ops).toHaveLength(1);
    expect(ops[0].success).toBe(true);
    expect(ops[0].userId).toBe(PRINCIPAL_ID);
    expect(leaksIn(lines.join('\n'))).toEqual([]);
  });

  test('fhir.search over NONE-level entries with total and next leaks nothing', async () => {
    const { audit, guard, middleware, identity: idp } = realChain();
    const nextUrl = `https://upstream.example.org/fhir?_getpages=x&marker=${CANARY}`;
    const provider = {
      search: jest.fn(async () => ({
        total: 3,
        entry: [
          { resource: noneLevelValueSet('vs-1') },
          { resource: noneLevelValueSet('vs-2') }
        ],
        link: [{ relation: 'next', url: nextUrl }]
      }))
    };
    const tools = makeFhirTools(provider as any, guard, audit, middleware, idp);

    const res = await tools.handleSearch({ resourceType: 'ValueSet' }, CONNECTION);

    expect(res.isError).toBeUndefined();
    const body = JSON.parse(res.content[0].text);
    expect(body.returned).toBe(2);
    expect(body.entries).toHaveLength(2);
    expect(leaksIn(res.content[0].text)).toEqual([]);
    expect(res.content[0].text).not.toContain('upstream.example.org');
    expect(body).not.toHaveProperty('next');
    expect(body).not.toHaveProperty('nextPage');
    expect(leaksIn(lines.join('\n'))).toEqual([]);
  });

  test('a suppressed entry removes total and the Canary in it never reaches reply or audit', async () => {
    const { audit, guard, middleware, identity: idp } = realChain();
    const provider = {
      search: jest.fn(async () => ({
        total: 2,
        entry: [
          { resource: noneLevelValueSet('vs-1') },
          // Coverage is RESTRICTED; this principal lacks restricted:read.
          { resource: { resourceType: 'Coverage', id: 'c1', subscriberId: CANARY } }
        ],
        link: [{ relation: 'next', url: `https://upstream.example.org/p?c=${CANARY}` }]
      }))
    };
    const tools = makeFhirTools(provider as any, guard, audit, middleware, idp);

    const res = await tools.handleSearch({ resourceType: 'ValueSet' }, CONNECTION);

    expect(res.isError).toBeUndefined();
    const body = JSON.parse(res.content[0].text);
    expect(body.returned).toBe(1);
    expect(body).not.toHaveProperty('total');
    expect(leaksIn(res.content[0].text)).toEqual([]);

    const search = auditRecords().find(r => r.operation === 'fhir.search')!;
    expect(search.success).toBe(true);
    expect(search.userId).toBe(PRINCIPAL_ID);
    expect(leaksIn(lines.join('\n'))).toEqual([]);
  });

  test('terminology.expand drops every non-projected field that carries the Canary', async () => {
    const { audit, middleware } = realChain();
    const provider = {
      expand: jest.fn(async () => ({
        resourceType: 'ValueSet',
        url: 'http://example.org/vs/demo',
        version: '1',
        text: { status: 'generated', div: `<div>${CANARY}</div>` },
        description: `Mentions ${CANARY}`,
        contained: [{ resourceType: 'Patient', id: 'p1', name: [{ text: CANARY }] }],
        extension: [{ url: 'http://example.org/ext', valueString: CANARY }],
        expansion: {
          total: 1,
          parameter: [{ name: 'note', valueString: CANARY }],
          extension: [{ url: 'http://example.org/ext', valueString: CANARY }],
          contains: [
            {
              system: 'http://example.org/cs',
              code: 'a',
              display: 'Alpha',
              designation: [{ value: CANARY }],
              extension: [{ url: 'http://example.org/ext', valueString: CANARY }]
            }
          ]
        }
      }))
    };
    const tools = makeTerminologyTools(provider as any, audit, middleware, identity());

    const res = await tools.handleExpand({ url: 'http://example.org/vs/demo' }, CONNECTION);

    expect(res.isError).toBeUndefined();
    const body = JSON.parse(res.content[0].text);
    expect(body).toEqual({
      url: 'http://example.org/vs/demo',
      version: '1',
      total: 1,
      contains: [{ system: 'http://example.org/cs', code: 'a', display: 'Alpha' }]
    });
    expect(leaksIn(res.content[0].text)).toEqual([]);

    const rec = auditRecords().find(r => r.operation === 'terminology.expand')!;
    expect(rec.success).toBe(true);
    expect(leaksIn(lines.join('\n'))).toEqual([]);
  });
});

describe('handler level: handleRead, handleSearch, handleCreate against a stub Provider', () => {
  test('handleRead returns the masked resource and writes one audit record', async () => {
    const { audit, guard, middleware, identity: idp } = realChain();
    const provider = {
      read: jest.fn(async () => ({
        resourceType: 'Patient',
        id: 'pat-1',
        name: [{ family: 'Example', given: ['Sample'], text: `Sample Example ${CANARY}` }],
        identifier: [{ system: 'http://example.org/ids', value: CANARY }]
      }))
    };
    const tools = makeFhirTools(provider as any, guard, audit, middleware, idp);

    const res = await tools.handleRead({ resourceType: 'Patient', id: 'pat-1' }, CONNECTION);

    expect(provider.read).toHaveBeenCalledTimes(1);
    expect(provider.read.mock.calls[0].slice(0, 2)).toEqual(['Patient', 'pat-1']);
    expect(res.isError).toBeUndefined();
    expect(JSON.parse(res.content[0].text).resource.resourceType).toBe('Patient');
    expect(leaksIn(res.content[0].text)).toEqual([]);

    const ops = auditRecords().filter(r => r.operation === 'fhir.read');
    expect(ops).toHaveLength(1);
    expect(ops[0]).toMatchObject({ success: true, userId: PRINCIPAL_ID, sessionId: CONNECTION.connectionId });
    expect(typeof ops[0].traceId).toBe('string');
    expect(leaksIn(lines.join('\n'))).toEqual([]);
  });

  test('handleRead by a caller with no identity is denied before the Provider runs', async () => {
    const audit = new AuditLogger(true);
    const guard = new PhiGuard({ mode: 'safe', maskFields: [], removeFields: [] }, audit);
    const middleware = new SecurityMiddleware({ healthcareCompliant: true }, audit);
    const provider = { read: jest.fn(async () => ({ resourceType: 'Patient', id: 'pat-1' })) };
    const tools = makeFhirTools(provider as any, guard, audit, middleware);

    const res = await tools.handleRead({ resourceType: 'Patient', id: 'pat-1' }, CONNECTION);

    expect(res.isError).toBe(true);
    expect(res.content[0].text).toBe('Access denied');
    expect(provider.read).not.toHaveBeenCalled();
    const denial = auditRecords().find(r => r.operation === 'security.gate_denied')!;
    expect(denial.success).toBe(false);
    expect(denial.metadata.reason).toBe('no_principal');
  });

  test('handleSearch passes validated parameters to the Provider and audits the call', async () => {
    const { audit, guard, middleware, identity: idp } = realChain();
    const provider = {
      search: jest.fn(async () => ({
        total: 1,
        entry: [{ resource: { resourceType: 'Observation', id: 'obs-1', status: 'final' } }]
      }))
    };
    const tools = makeFhirTools(provider as any, guard, audit, middleware, idp);

    const res = await tools.handleSearch(
      { resourceType: 'Observation', params: { status: 'final' }, count: 5 },
      CONNECTION
    );

    expect(res.isError).toBeUndefined();
    expect(provider.search).toHaveBeenCalledTimes(1);
    const args = provider.search.mock.calls[0] as unknown as unknown[];
    expect(args[0]).toBe('Observation');
    expect(args[1]).toEqual({ status: 'final' });
    expect(args[3]).toBe(5);

    const body = JSON.parse(res.content[0].text);
    expect(body.returned).toBe(1);
    expect(body.entries[0].id).toBeDefined();

    const rec = auditRecords().find(r => r.operation === 'fhir.search')!;
    expect(rec).toMatchObject({ success: true, userId: PRINCIPAL_ID, sessionId: CONNECTION.connectionId });
    expect(rec.resourceType).toBe('Observation');
  });

  test('handleCreate forwards the body, returns only id and versionId, and audits without the body', async () => {
    const { audit, guard, middleware, identity: idp } = realChain();
    const provider = { create: jest.fn(async () => ({ id: 'new-1', meta: { versionId: '1' } })) };
    const tools = makeFhirTools(provider as any, guard, audit, middleware, idp);
    const body = {
      resourceType: 'Observation',
      status: 'final',
      code: { text: 'sample' },
      note: [{ text: `free text ${CANARY}` }]
    };

    const res = await tools.handleCreate({ resourceType: 'Observation', resource: body }, CONNECTION);

    expect(res.isError).toBeUndefined();
    expect(JSON.parse(res.content[0].text)).toEqual({ id: 'new-1', versionId: '1' });
    expect(provider.create).toHaveBeenCalledTimes(1);
    const [type, sent] = provider.create.mock.calls[0] as unknown as [string, Record<string, unknown>];
    expect(type).toBe('Observation');
    expect(sent.resourceType).toBe('Observation');
    expect(sent.status).toBe('final');

    const ops = auditRecords().filter(r => r.operation === 'fhir.create');
    expect(ops).toHaveLength(1);
    expect(ops[0]).toMatchObject({
      success: true,
      userId: PRINCIPAL_ID,
      sessionId: CONNECTION.connectionId,
      resourceType: 'Observation'
    });
    expect(typeof ops[0].traceId).toBe('string');
    // The write payload reaches the Provider by design; it must not reach the audit output.
    expect(leaksIn(res.content[0].text)).toEqual([]);
    expect(leaksIn(lines.join('\n'))).toEqual([]);
  });

  test('handleCreate with a read-only principal never reaches the Provider', async () => {
    const { audit, guard, middleware, identity: idp } = realChain('system/*.read');
    const provider = { create: jest.fn(async () => ({ id: 'n' })) };
    const tools = makeFhirTools(provider as any, guard, audit, middleware, idp);

    const res = await tools.handleCreate(
      { resourceType: 'Observation', resource: { resourceType: 'Observation', status: 'final' } },
      CONNECTION
    );

    expect(res.isError).toBe(true);
    expect(res.content[0].text).toBe('Access denied');
    expect(provider.create).not.toHaveBeenCalled();
    const denial = auditRecords().find(r => r.operation === 'security.gate_denied')!;
    expect(denial.metadata.reason).toBe('permission_denied');
  });
});
