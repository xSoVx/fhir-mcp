import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import { makeFhirTools, ToolCalls } from './fixtures/pipeline-harness.js';
import { FhirProvider } from '../providers/fhir-provider.js';
import { PhiGuard } from '../security/phi-guard.js';
import { AuditLogger } from '../security/audit-logger.js';
import { SecurityMiddleware } from '../security/security-middleware.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';
import type { ConnectionContext } from '../tools/security-gate.js';

/**
 * Feature: mcp-registry-publish-remediation, task 3.9
 * Write-authorization matrix for fhir.create / fhir.update.
 *
 * **Validates: Requirements 3.17**
 *
 * Layer 1 (gate): FhirTools.handleCreate / handleUpdate must deny before any
 * provider call for missing identity, read-only identity, mismatched types and
 * path-shaped resourceType strings.
 * Layer 2 (provider): FhirProvider itself rejects path-shaped types with no
 * network request, so the provider is safe even if the gate is bypassed.
 *
 * The gate's own unit cases live in security-gate.test.ts and are not repeated.
 */

const CONNECTION: ConnectionContext = { connectionId: 'conn-matrix-1' };
const DENIED = 'Access denied';
const INVALID = 'Invalid arguments';

const PATH_TYPES = ['../x', 'a/b', 'a?b', 'a#b', '//host/x'] as const;

function observation(type = 'Observation') {
  return { resourceType: type, status: 'final', code: { text: 'x' } };
}

function createArgs(argType: string, bodyType: string) {
  return { resourceType: argType, resource: observation(bodyType) };
}

function updateArgs(argType: string, bodyType: string) {
  return { ...createArgs(argType, bodyType), id: 'abc1' };
}

type Harness = {
  tools: ToolCalls;
  provider: FhirProvider;
  create: jest.SpiedFunction<FhirProvider['create']>;
  update: jest.SpiedFunction<FhirProvider['update']>;
};

function harness(scopes?: string): Harness {
  const provider = new FhirProvider('http://fhir.invalid/base');
  const create = jest
    .spyOn(provider, 'create')
    .mockResolvedValue({ resourceType: 'Observation', id: 'new1', meta: { versionId: '1' } } as never);
  const update = jest
    .spyOn(provider, 'update')
    .mockResolvedValue({ resourceType: 'Observation', id: 'abc1', meta: { versionId: '2' } } as never);

  const auditLogger = new AuditLogger(true);
  const identity = new StaticIdentityProvider(
    scopes ? buildPrincipal('svc-matrix', scopes, 'configured-service-identity', 'test') : undefined
  );
  const tools = makeFhirTools(
    provider,
    {} as PhiGuard,
    auditLogger,
    new SecurityMiddleware({}, auditLogger),
    identity
  );
  return { tools, provider, create, update };
}

describe('write-authorization matrix: gate via handleCreate / handleUpdate', () => {
  beforeEach(() => {
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    jest.spyOn(console, 'info').mockImplementation(() => undefined);
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => {
    jest.restoreAllMocks();
  });

  const identities: Array<[string, string | undefined]> = [
    ['no identity', undefined],
    ['read-only identity', 'system/*.read'],
    ['restricted-read-only identity', 'x-restricted/*.read']
  ];

  test.each(identities)('%s: create and update are denied before the provider', async (_label, scopes) => {
    const h = harness(scopes);
    const c = await h.tools.handleCreate(createArgs('Observation', 'Observation'), CONNECTION);
    const u = await h.tools.handleUpdate(updateArgs('Observation', 'Observation'), CONNECTION);
    for (const r of [c, u]) {
      expect(r.isError).toBe(true);
      expect(r.content[0].text).toBe(DENIED);
    }
    expect(h.create).not.toHaveBeenCalled();
    expect(h.update).not.toHaveBeenCalled();
  });

  test('write identity: matching allow-listed types reach the provider', async () => {
    const h = harness('system/*.write');
    const c = await h.tools.handleCreate(createArgs('Observation', 'Observation'), CONNECTION);
    const u = await h.tools.handleUpdate(updateArgs('Observation', 'Observation'), CONNECTION);
    expect(c.isError).toBeUndefined();
    expect(u.isError).toBeUndefined();
    expect(h.create).toHaveBeenCalledTimes(1);
    expect(h.update).toHaveBeenCalledTimes(1);
    expect(h.create.mock.calls[0][0]).toBe('Observation');
    expect(h.update.mock.calls[0][0]).toBe('Observation');
  });

  test('write identity: mismatched top-level and body types are denied', async () => {
    const h = harness('system/*.write');
    const c = await h.tools.handleCreate(createArgs('Patient', 'Observation'), CONNECTION);
    const u = await h.tools.handleUpdate(updateArgs('Observation', 'Patient'), CONNECTION);
    for (const r of [c, u]) {
      expect(r.isError).toBe(true);
      expect(r.content[0].text).toBe(INVALID);
    }
    expect(h.create).not.toHaveBeenCalled();
    expect(h.update).not.toHaveBeenCalled();
  });

  test.each(PATH_TYPES)('write identity: path-shaped resourceType %s is denied (matching and mismatched body)', async type => {
    const h = harness('system/*.write');
    const results = [
      await h.tools.handleCreate(createArgs(type, type), CONNECTION),
      await h.tools.handleCreate(createArgs(type, 'Observation'), CONNECTION),
      await h.tools.handleCreate(createArgs('Observation', type), CONNECTION),
      await h.tools.handleUpdate(updateArgs(type, type), CONNECTION),
      await h.tools.handleUpdate(updateArgs(type, 'Observation'), CONNECTION),
      await h.tools.handleUpdate(updateArgs('Observation', type), CONNECTION)
    ];
    for (const r of results) {
      expect(r.isError).toBe(true);
      expect(r.content[0].text).toBe(INVALID);
      // Denial text never echoes the offending value.
      expect(r.content[0].text).not.toContain(type);
    }
    expect(h.create).not.toHaveBeenCalled();
    expect(h.update).not.toHaveBeenCalled();
  });

  test('path-shaped resourceType is denied for a read-only identity too (identity checked first)', async () => {
    const h = harness('system/*.read');
    const r = await h.tools.handleCreate(createArgs('../x', '../x'), CONNECTION);
    expect(r.content[0].text).toBe(DENIED);
    expect(h.create).not.toHaveBeenCalled();
  });
});

describe('write-authorization matrix: provider rejects path strings with no network request', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  function network(provider: FhirProvider) {
    const client = (provider as unknown as { client: Record<'get' | 'post' | 'put', unknown> }).client;
    const fail = () => Promise.reject(new Error('network must not be reached'));
    return {
      get: jest.spyOn(client as { get: () => Promise<unknown> }, 'get').mockImplementation(fail),
      post: jest.spyOn(client as { post: () => Promise<unknown> }, 'post').mockImplementation(fail),
      put: jest.spyOn(client as { put: () => Promise<unknown> }, 'put').mockImplementation(fail)
    };
  }

  test.each(PATH_TYPES)('create/update/read/search reject %s before any request', async type => {
    const provider = new FhirProvider('http://fhir.invalid/base');
    const net = network(provider);
    const body = observation() as never;

    await expect(provider.create(type, body)).rejects.toThrow(/Unsafe URL segment|Invalid resource type/);
    await expect(provider.update(type, 'abc1', body)).rejects.toThrow(/Unsafe URL segment|Invalid resource type/);
    await expect(provider.read(type, 'abc1')).rejects.toThrow(/Unsafe URL segment|Invalid resource type/);
    await expect(provider.search(type, {})).rejects.toThrow(/Unsafe URL segment|Invalid resource type/);

    expect(net.get).not.toHaveBeenCalled();
    expect(net.post).not.toHaveBeenCalled();
    expect(net.put).not.toHaveBeenCalled();
  });

  test.each(['../x', 'a/b', 'a?b', 'a#b', '//host/x'])('update rejects path-shaped id %s with no request', async id => {
    const provider = new FhirProvider('http://fhir.invalid/base');
    const net = network(provider);
    await expect(provider.update('Observation', id, observation() as never)).rejects.toThrow();
    expect(net.put).not.toHaveBeenCalled();
  });

  test('rejection messages do not echo the rejected value', async () => {
    const provider = new FhirProvider('http://fhir.invalid/base');
    network(provider);
    await expect(provider.create('//host/x', observation() as never)).rejects.toThrow(/^(?!.*host).*$/);
  });
});
