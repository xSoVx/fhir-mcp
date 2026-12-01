import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import { AuditLogger } from '../security/audit-logger.js';
import { makeFhirTools, makeTerminologyTools } from './fixtures/pipeline-harness.js';
import { buildPrincipal, StaticIdentityProvider } from '../security/identity.js';

/**
 * Feature: mcp-registry-publish-remediation, task 9.4
 * Requirements 7.1, 7.3, 7.8, 7.10, 7.16.
 *
 * Handlers pass the gate's traceId, principal id and connection id to every
 * audit call, and neither the audit record nor the client reply carries a raw
 * error message (finding M-13). All values are obvious placeholders.
 */

const CONNECTION = { connectionId: 'conn-corr-1' };
const MESSAGE_MARKER = 'boom-message-marker-should-never-appear';

const middleware = {
  processRequest: async (_c: unknown, args: unknown) => ({ allowed: true, validatedInput: args }),
  getStats: () => ({})
};

const guardAllow = {
  authorizeAndMaskResource: async (r: unknown) => ({ authorized: true, maskedResource: r })
};

function identity(scopes = 'system/*.read system/*.write') {
  return new StaticIdentityProvider(
    buildPrincipal('svc-corr', scopes, 'configured-service-identity', 'test')
  );
}

let lines: string[];

function records(): Array<Record<string, any>> {
  return lines.map(l => JSON.parse(l));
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

describe('audit correlation: principal, connection and trace on every record', () => {
  test('create and update carry the Principal id and connection id, each with its own traceId', async () => {
    const provider = {
      create: async () => ({ id: 'new-1', meta: { versionId: '1' } }),
      update: async () => ({ id: 'new-1', meta: { versionId: '2' } })
    };
    const tools = makeFhirTools(
      provider as any, guardAllow as any, new AuditLogger(true), middleware as any, identity()
    );

    const body = { resourceType: 'Observation', status: 'final', code: { text: 'x' } };
    const c = await tools.handleCreate({ resourceType: 'Observation', resource: body }, CONNECTION);
    const u = await tools.handleUpdate({ resourceType: 'Observation', id: 'new-1', resource: body }, CONNECTION);
    expect(c.isError).toBeUndefined();
    expect(u.isError).toBeUndefined();

    const ops = records().filter(r => r.operation === 'fhir.create' || r.operation === 'fhir.update');
    expect(ops).toHaveLength(2);
    for (const r of ops) {
      expect(r.userId).toBe('svc-corr');
      expect(r.sessionId).toBe(CONNECTION.connectionId);
      expect(typeof r.traceId).toBe('string');
    }
    expect(ops[0].traceId).not.toBe(ops[1].traceId);
  });

  test('every record of one search request shares one traceId and userId', async () => {
    const provider = {
      search: async () => ({
        entry: [{ resource: { resourceType: 'Patient', id: 'a' } }, { resource: { resourceType: 'Patient', id: 'b' } }]
      })
    };
    let n = 0;
    const guard = {
      authorizeAndMaskResource: async (r: unknown) => {
        if (n++ === 0) throw new TypeError(MESSAGE_MARKER);
        return { authorized: true, maskedResource: r };
      }
    };
    const tools = makeFhirTools(
      provider as any, guard as any, new AuditLogger(true), middleware as any, identity()
    );

    const res = await tools.handleSearch({ resourceType: 'Patient' }, CONNECTION);
    expect(res.isError).toBeUndefined();

    const rs = records().filter(r => r.operation === 'phi.masking_failure' || r.operation === 'fhir.search');
    expect(rs.map(r => r.operation).sort()).toEqual(['fhir.search', 'phi.masking_failure']);
    expect(new Set(rs.map(r => r.traceId)).size).toBe(1);
    expect(new Set(rs.map(r => r.userId))).toEqual(new Set(['svc-corr']));
    expect(new Set(rs.map(r => r.sessionId))).toEqual(new Set([CONNECTION.connectionId]));
  });

  test('terminology success records carry principal, connection and trace', async () => {
    const provider = { lookup: async () => ({ valid: true }) };
    const tools = makeTerminologyTools(provider as any, new AuditLogger(true), middleware as any, identity());
    await tools.handleLookup({ system: 'http://example.org/cs', code: 'abc' }, CONNECTION);

    const r = records().find(x => x.operation === 'terminology.lookup')!;
    expect(r.userId).toBe('svc-corr');
    expect(r.sessionId).toBe(CONNECTION.connectionId);
    expect(r.traceId).toBeTruthy();
  });
});

describe('error sites: class or HTTP status only (M-13)', () => {
  const failing = () => {
    throw new RangeError(MESSAGE_MARKER);
  };

  test('fhir handlers audit the class and reply with the class, never the message', async () => {
    const provider = {
      getCapabilities: failing, search: failing, read: failing, create: failing, update: failing
    };
    const tools = makeFhirTools(
      provider as any, guardAllow as any, new AuditLogger(true), middleware as any, identity()
    );
    const body = { resourceType: 'Observation', status: 'final', code: { text: 'x' } };
    const results = [
      await tools.handleCapabilities({}, CONNECTION),
      await tools.handleSearch({ resourceType: 'Observation' }, CONNECTION),
      await tools.handleRead({ resourceType: 'Observation', id: 'x1' }, CONNECTION),
      await tools.handleCreate({ resourceType: 'Observation', resource: body }, CONNECTION),
      await tools.handleUpdate({ resourceType: 'Observation', id: 'x1', resource: body }, CONNECTION)
    ];
    for (const res of results) {
      expect(res.isError).toBe(true);
      expect(res.content[0].text).toContain('RangeError');
      expect(res.content[0].text).not.toContain(MESSAGE_MARKER);
    }
    const failures = records().filter(r => r.success === false && r.operation.startsWith('fhir.'));
    expect(failures).toHaveLength(5);
    for (const r of failures) {
      expect(r.error).toBe('RangeError');
      expect(r.userId).toBe('svc-corr');
      expect(r.sessionId).toBe(CONNECTION.connectionId);
    }
    expect(lines.join('\n')).not.toContain(MESSAGE_MARKER);
  });

  test('terminology handlers audit the class and reply with the class', async () => {
    const provider = { expand: failing, lookup: failing, translate: failing };
    const tools = makeTerminologyTools(provider as any, new AuditLogger(true), middleware as any, identity());
    const results = [
      await tools.handleExpand({ url: 'http://example.org/vs' }, CONNECTION),
      await tools.handleLookup({ system: 'http://example.org/cs', code: 'abc' }, CONNECTION),
      await tools.handleTranslate({ system: 'http://example.org/cs', code: 'abc' }, CONNECTION)
    ];
    for (const res of results) {
      expect(res.isError).toBe(true);
      expect(res.content[0].text).toContain('RangeError');
      expect(res.content[0].text).not.toContain(MESSAGE_MARKER);
    }
    const failures = records().filter(r => r.success === false && r.operation.startsWith('terminology.'));
    expect(failures).toHaveLength(3);
    expect(failures.every(r => r.error === 'RangeError' && r.userId === 'svc-corr' && r.sessionId === CONNECTION.connectionId)).toBe(true);
    expect(lines.join('\n')).not.toContain(MESSAGE_MARKER);
  });

  test('an upstream HTTP error replies with the status only', async () => {
    const upstream = Object.assign(new Error(`${MESSAGE_MARKER} https://upstream.example.org/x`), {
      response: { status: 503, data: MESSAGE_MARKER }
    });
    const provider = { read: async () => { throw upstream; } };
    const tools = makeFhirTools(
      provider as any, guardAllow as any, new AuditLogger(true), middleware as any, identity()
    );
    const res = await tools.handleRead({ resourceType: 'Observation', id: 'x1' }, CONNECTION);
    expect(res.content[0].text).toBe('Error reading resource: HTTP 503');
    expect(lines.join('\n')).not.toContain(MESSAGE_MARKER);
  });
});

describe('write tools are refused when audit is disabled', () => {
  test('create and update never reach the provider', async () => {
    const provider = {
      create: jest.fn(async () => ({ id: 'n' })),
      update: jest.fn(async () => ({ id: 'n' }))
    };
    const tools = makeFhirTools(
      provider as any, guardAllow as any, new AuditLogger(false), middleware as any, identity()
    );
    const body = { resourceType: 'Observation', status: 'final', code: { text: 'x' } };
    const c = await tools.handleCreate({ resourceType: 'Observation', resource: body }, CONNECTION);
    const u = await tools.handleUpdate({ resourceType: 'Observation', id: 'x1', resource: body }, CONNECTION);
    expect(c.isError).toBe(true);
    expect(u.isError).toBe(true);
    expect(provider.create).not.toHaveBeenCalled();
    expect(provider.update).not.toHaveBeenCalled();
  });
});
