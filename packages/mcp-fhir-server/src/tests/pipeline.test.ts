import { describe, test, expect, beforeEach, afterEach, jest } from '@jest/globals';
import fc from 'fast-check';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AuditLogger } from '../security/audit-logger.js';
import { buildPrincipal, StaticIdentityProvider, ANONYMOUS_IDENTITY_PROVIDER } from '../security/identity.js';
import { TOOL_REGISTRY, ToolDefinition } from '../tools/tool-registry.js';
import { R4_RESOURCE_TYPES } from '../types/r4-resources.js';
import { levelOf } from '../types/resource-policy.js';
import { PHILevel } from '../types/phi-types.js';
import { makeRunner } from './fixtures/pipeline-harness.js';

/**
 * Task 16.4 (design finding F2, invariant S1): one pipeline runner.
 *
 * Behavioural checks run the real gate and runner with a spy registry; the
 * structural checks scan the source. Provider data is a stub, and every value
 * is an obvious placeholder.
 */

const SRC = join(dirname(fileURLToPath(import.meta.url)), '..');
const CONNECTION = { connectionId: 'conn-pipeline-1' };
const SELF = 'tests/pipeline.test.ts';

const middleware = {
  processRequest: async (_c: unknown, args: unknown) => ({ allowed: true, validatedInput: args }),
  getStats: () => ({})
};

const allowGuard = {
  authorizeAndMaskResource: async (r: unknown) => ({ authorized: true, maskedResource: r })
};

const identityFor = (scopes?: string) =>
  scopes === undefined
    ? ANONYMOUS_IDENTITY_PROVIDER
    : new StaticIdentityProvider(buildPrincipal('svc-pipeline', scopes, 'configured-service-identity', 'test'));

/** A valid call per registered tool, and canned upstream data its reply hook accepts. */
const SAMPLES: Record<string, { args: unknown; data: unknown }> = {
  'fhir.capabilities': {
    args: {},
    data: { fhirVersion: '4.0.1', formats: ['json'], resources: [], terminologyOps: [] }
  },
  'fhir.search': {
    args: { resourceType: 'Patient' },
    data: { entry: [{ resource: { resourceType: 'Patient', id: 'p1' } }] }
  },
  'fhir.read': { args: { resourceType: 'Patient', id: 'a1' }, data: { resourceType: 'Patient', id: 'a1' } },
  'fhir.create': {
    args: { resourceType: 'Observation', resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } } },
    data: { id: 'n1', meta: { versionId: '1' } }
  },
  'fhir.update': {
    args: { resourceType: 'Observation', id: 'o1', resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } } },
    data: { id: 'o1', meta: { versionId: '2' } }
  },
  'terminology.expand': { args: { url: 'http://example.org/vs' }, data: { total: 0, contains: [] } },
  'terminology.lookup': { args: { system: 'http://example.org/cs', code: 'x' }, data: { valid: true } },
  'terminology.translate': { args: { system: 'http://example.org/cs', code: 'x' }, data: { result: true } }
};

let lines: string[];
interface AuditRec {
  operation: string;
  success: boolean;
  traceId: string;
  userId?: string;
  sessionId?: string;
  error?: string;
  resourceType?: string;
}
const records = (): AuditRec[] => lines.map(l => JSON.parse(l) as AuditRec);

beforeEach(() => {
  lines = [];
  jest.spyOn(console, 'error').mockImplementation(((line: unknown) => {
    if (typeof line === 'string' && line.startsWith('{')) lines.push(line);
  }) as never);
});

afterEach(() => {
  jest.restoreAllMocks();
});

type Spy = jest.Mock<(input: unknown, ctx: unknown) => Promise<unknown>>;

/** Registry whose executors are spies returning canned data; order records every stage touched. */
function spyRegistry(order: string[]) {
  const spies = new Map<string, Spy>();
  const registry = new Map<string, ToolDefinition>();
  for (const [name, def] of TOOL_REGISTRY) {
    const spy = jest.fn(async () => {
      order.push(`executor:${name}`);
      return SAMPLES[name].data;
    }) as Spy;
    spies.set(name, spy);
    registry.set(name, { ...def, executor: spy as unknown as ToolDefinition['executor'] });
  }
  return { registry: registry as ReadonlyMap<string, ToolDefinition>, spies };
}

describe('S1 (behaviour): every registered tool runs through the runner', () => {
  test('every tool reaches its executor exactly once, with validated input and a restricted context', async () => {
    expect(Object.keys(SAMPLES).sort()).toEqual(Array.from(TOOL_REGISTRY.keys()).sort());
    const order: string[] = [];
    const { registry, spies } = spyRegistry(order);
    const identity = identityFor('system/*.read system/*.write x-restricted/*.read');
    const live = identity.resolvePrincipal();
    const runner = makeRunner({
      fhir: {}, terminology: {}, guard: allowGuard, audit: new AuditLogger(true), middleware, identity, registry
    });

    for (const [name, sample] of Object.entries(SAMPLES)) {
      lines = [];
      const reply = await runner.run(name, sample.args, CONNECTION);
      expect(reply.isError).toBeUndefined();
      expect(reply.content[0].text.length).toBeGreaterThan(0);

      const spy = spies.get(name) as Spy;
      expect(spy).toHaveBeenCalledTimes(1);
      const [input, ctx] = spy.mock.calls[0] as [unknown, Record<string, unknown>];
      // Only schema-validated input goes in.
      expect(input).toEqual((TOOL_REGISTRY.get(name) as ToolDefinition).schema.parse(sample.args));
      // The context carries providers, trace id and a principal summary, nothing else.
      expect(Object.keys(ctx).sort()).toEqual(['fhir', 'principal', 'terminology', 'traceId']);
      expect(Object.isFrozen(ctx)).toBe(true);
      const summary = ctx.principal as { id: string; permissions: string[] };
      expect(summary).not.toBe(live);
      expect(Object.keys(summary).sort()).toEqual(['id', 'permissions']);
      expect(summary.id).toBe('svc-pipeline');
      expect(Object.isFrozen(summary)).toBe(true);
      // The runner's audit record carries the same trace id as the executor saw.
      const audit = records().find(r => r.operation === name);
      expect(audit?.traceId).toBe(ctx.traceId);
      expect(audit).toMatchObject({ success: true, userId: 'svc-pipeline', sessionId: CONNECTION.connectionId });
    }
  });

  test('stage order: gate checks, then executor, then masking, then audit', async () => {
    const order: string[] = [];
    const { registry } = spyRegistry(order);
    const audit = new AuditLogger(true);
    jest.spyOn(audit, 'logFhirOperation').mockImplementation((() => { order.push('audit'); }) as never);
    const runner = makeRunner({
      fhir: {},
      terminology: {},
      audit,
      registry,
      identity: identityFor('system/*.read'),
      middleware: {
        processRequest: async (_c: unknown, args: unknown) => {
          order.push('middleware');
          return { allowed: true, validatedInput: args };
        }
      },
      guard: {
        authorizeAndMaskResource: async (r: unknown) => {
          order.push('guard');
          return { authorized: true, maskedResource: r };
        }
      }
    });

    const reply = await runner.run('fhir.read', SAMPLES['fhir.read'].args, CONNECTION);
    expect(reply.isError).toBeUndefined();
    expect(order).toEqual(['middleware', 'executor:fhir.read', 'guard', 'audit']);
  });

  test('a denied call never reaches an executor', async () => {
    const order: string[] = [];
    const { registry, spies } = spyRegistry(order);
    const anonymous = makeRunner({ fhir: {}, terminology: {}, guard: allowGuard, audit: new AuditLogger(true), middleware, registry });
    const readOnly = makeRunner({
      fhir: {}, terminology: {}, guard: allowGuard, audit: new AuditLogger(true), middleware, registry,
      identity: identityFor('system/*.read')
    });

    const full = makeRunner({
      fhir: {}, terminology: {}, guard: allowGuard, audit: new AuditLogger(true), middleware, registry,
      identity: identityFor('system/*.read system/*.write x-restricted/*.read')
    });

    for (const [name, def] of TOOL_REGISTRY) {
      // A fully authorized caller still gets the fixed message for invalid arguments.
      const invalid = await full.run(name, 42, CONNECTION);
      expect(invalid).toMatchObject({ isError: true, content: [{ text: 'Invalid arguments' }] });
      // A missing connection id is refused.
      const noConnection = await readOnly.run(name, SAMPLES[name].args, { connectionId: '' });
      expect(noConnection).toMatchObject({ isError: true, content: [{ text: 'Access denied' }] });
      // Tools that need a permission refuse an anonymous caller.
      if (def.permission !== 'none') {
        const denied = await anonymous.run(name, SAMPLES[name].args, CONNECTION);
        expect(denied).toMatchObject({ isError: true, content: [{ text: 'Access denied' }] });
      }
      // A read-only principal cannot write.
      if (def.permission === 'patient:write') {
        const denied = await readOnly.run(name, SAMPLES[name].args, CONNECTION);
        expect(denied).toMatchObject({ isError: true, content: [{ text: 'Access denied' }] });
      }
    }
    for (const spy of spies.values()) expect(spy).not.toHaveBeenCalled();
    expect(order).toEqual([]);
  });

  test('an unknown tool name throws the fixed error and runs nothing', async () => {
    const order: string[] = [];
    const { registry, spies } = spyRegistry(order);
    const runner = makeRunner({ fhir: {}, terminology: {}, guard: allowGuard, audit: new AuditLogger(true), middleware, registry });
    for (const name of ['no.such.tool', 'constructor', '__proto__', 'toString', '']) {
      await expect(runner.run(name, {}, CONNECTION)).rejects.toThrow(/^Unknown tool$/);
    }
    for (const spy of spies.values()) expect(spy).not.toHaveBeenCalled();
  });

  test('a throwing executor yields the fixed class reply and one failure record, and never the message', async () => {
    const boom = new RangeError('boom-message-marker-should-never-appear');
    const registry = new Map(TOOL_REGISTRY) as Map<string, ToolDefinition>;
    for (const [name, def] of TOOL_REGISTRY) {
      registry.set(name, { ...def, executor: (async () => { throw boom; }) as ToolDefinition['executor'] });
    }
    const runner = makeRunner({
      fhir: {}, terminology: {}, guard: allowGuard, audit: new AuditLogger(true), middleware, registry,
      identity: identityFor('system/*.read system/*.write')
    });
    for (const [name, def] of TOOL_REGISTRY) {
      lines = [];
      const reply = await runner.run(name, SAMPLES[name].args, CONNECTION);
      expect(reply).toEqual({ content: [{ type: 'text', text: `${def.failureLabel}: RangeError` }], isError: true });
      const failures = records().filter(r => r.operation === name);
      expect(failures).toHaveLength(1);
      expect(failures[0]).toMatchObject({ success: false, error: 'RangeError', userId: 'svc-pipeline' });
      expect(lines.join('\n')).not.toContain('boom-message-marker');
    }
  });
});

describe('a caller cannot get a RESTRICTED read with patient:read by any route (closes the 16.1 gap)', () => {
  /** Provider stub that records whether upstream was ever reached. */
  function readerWith(scopes: string) {
    const fhir = {
      read: jest.fn(async (type: string, id: string) => ({ resourceType: type, id })),
      search: jest.fn(async (type: string) => ({ entry: [{ resource: { resourceType: type, id: 'r1' } }] })),
      create: jest.fn(async () => ({ id: 'n1' })),
      update: jest.fn(async () => ({ id: 'n1' }))
    };
    const audit = new AuditLogger(true);
    const runner = makeRunner({ fhir, guard: allowGuard, audit, middleware, identity: identityFor(scopes) });
    return { fhir, runner };
  }

  const RESTRICTED_TYPES = R4_RESOURCE_TYPES.filter(t => levelOf(t) === PHILevel.RESTRICTED);
  const HOSTILE_TYPES = ['NotAnR4Type', 'constructor', '__proto__', 'toString', 'patient', ' Patient', 'Patient ', 'Patient/1', '..', ''];

  test('there is at least one RESTRICTED type to test (anti-vacuity)', () => {
    expect(RESTRICTED_TYPES.length).toBeGreaterThan(0);
    expect(RESTRICTED_TYPES).toContain('Coverage');
  });

  test.each(['fhir.read', 'fhir.search'])('%s: every RESTRICTED or unknown type is denied with patient:read alone', async tool => {
    const { fhir, runner } = readerWith('system/*.read');
    for (const type of [...RESTRICTED_TYPES, ...HOSTILE_TYPES]) {
      const args = tool === 'fhir.read' ? { resourceType: type, id: 'a1' } : { resourceType: type };
      const reply = await runner.run(tool, args, CONNECTION);
      expect(reply).toEqual({ content: [{ type: 'text', text: 'Access denied' }], isError: true });
    }
    expect(fhir.read).not.toHaveBeenCalled();
    expect(fhir.search).not.toHaveBeenCalled();
  });

  test('extra arguments claiming a lower permission change nothing', async () => {
    const { fhir, runner } = readerWith('system/*.read');
    const forged = {
      resourceType: 'Coverage', id: 'a1',
      requiredPermission: 'patient:read', permission: 'none', permissions: ['patient:read'], bodyResourceType: 'Patient'
    };
    expect((await runner.run('fhir.read', forged, CONNECTION)).isError).toBe(true);
    expect((await runner.run('fhir.search', { ...forged, id: undefined }, CONNECTION)).isError).toBe(true);
    expect(fhir.read).not.toHaveBeenCalled();
    expect(fhir.search).not.toHaveBeenCalled();
  });

  test('the restricted grant alone is not enough, and both grants together are', async () => {
    const restrictedOnly = readerWith('x-restricted/*.read');
    const denied = await restrictedOnly.runner.run('fhir.read', { resourceType: 'Coverage', id: 'a1' }, CONNECTION);
    expect(denied.isError).toBe(true);
    expect(restrictedOnly.fhir.read).not.toHaveBeenCalled();

    const both = readerWith('system/*.read x-restricted/*.read');
    const allowed = await both.runner.run('fhir.read', { resourceType: 'Coverage', id: 'a1' }, CONNECTION);
    expect(allowed.isError).toBeUndefined();
    expect(both.fhir.read).toHaveBeenCalledTimes(1);
  });

  test('a write principal still cannot read a RESTRICTED type', async () => {
    const { fhir, runner } = readerWith('system/*.write');
    const reply = await runner.run('fhir.read', { resourceType: 'Coverage', id: 'a1' }, CONNECTION);
    expect(reply.isError).toBe(true);
    expect(fhir.read).not.toHaveBeenCalled();
  });

  test('Property: for any resourceType string whose level is RESTRICTED, patient:read never reaches upstream', async () => {
    // **Validates: Requirements 3.2**
    const { fhir, runner } = readerWith('system/*.read');
    const typeArb = fc.oneof(fc.constantFrom(...R4_RESOURCE_TYPES), fc.string({ maxLength: 24 }));
    await fc.assert(
      fc.asyncProperty(typeArb, fc.constantFrom('fhir.read', 'fhir.search'), async (type, tool) => {
        fhir.read.mockClear();
        fhir.search.mockClear();
        const args = tool === 'fhir.read' ? { resourceType: type, id: 'a1' } : { resourceType: type };
        const reply = await runner.run(tool, args, CONNECTION);
        if (levelOf(type) === PHILevel.RESTRICTED) {
          expect(reply.isError).toBe(true);
          expect(fhir.read).not.toHaveBeenCalled();
          expect(fhir.search).not.toHaveBeenCalled();
        } else {
          // Anti-vacuity: the allowed branch really reaches upstream.
          expect(reply.isError).toBeUndefined();
          expect(fhir.read.mock.calls.length + fhir.search.mock.calls.length).toBe(1);
        }
      }),
      { numRuns: 150 }
    );
  });
});

describe('runner details: replies and audit by outcome', () => {
  const principalScopes = 'system/*.read system/*.write';

  test('toolNames lists the registry in publication order', () => {
    const runner = makeRunner({ audit: new AuditLogger(true) });
    expect(runner.toolNames()).toEqual(Array.from(TOOL_REGISTRY.keys()));
  });

  test('a missing connection object is a denial, not an exception', async () => {
    const runner = makeRunner({ fhir: {}, audit: new AuditLogger(true), middleware, identity: identityFor(principalScopes) });
    const reply = await runner.run('fhir.capabilities', {}, undefined as never);
    expect(reply).toEqual({ content: [{ type: 'text', text: 'Access denied' }], isError: true });
  });

  test('a read the guard withholds replies with the fixed phi_denied text, never the guard reason, and audits the code', async () => {
    const guard = { authorizeAndMaskResource: async () => ({ authorized: false, reason: 'blocked' }) };
    const fhir = { read: async () => ({ resourceType: 'Patient', id: 'a1' }) };
    const runner = makeRunner({ fhir, guard, audit: new AuditLogger(true), middleware, identity: identityFor(principalScopes) });

    const reply = await runner.run('fhir.read', SAMPLES['fhir.read'].args, CONNECTION);

    expect(reply).toEqual({ content: [{ type: 'text', text: 'Access denied' }], isError: true });
    expect(JSON.stringify(reply)).not.toContain('blocked');
    const rec = records().filter(r => r.operation === 'fhir.read');
    expect(rec).toHaveLength(1);
    expect(rec[0]).toMatchObject({ success: false, resourceType: 'Patient', userId: 'svc-pipeline', error: 'phi_denied' });
    expect(typeof rec[0].traceId).toBe('string');
  });

  test('a guard decision without a reason gets the same fixed text', async () => {
    const guard = { authorizeAndMaskResource: async () => ({ authorized: false }) };
    const fhir = { read: async () => ({ resourceType: 'Patient', id: 'a1' }) };
    const runner = makeRunner({ fhir, guard, audit: new AuditLogger(true), middleware, identity: identityFor(principalScopes) });
    const reply = await runner.run('fhir.read', SAMPLES['fhir.read'].args, CONNECTION);
    expect(reply.content[0].text).toBe('Access denied');
  });

  test('a masking failure on one search entry is counted, recorded by class and keeps one trace', async () => {
    let n = 0;
    const guard = {
      authorizeAndMaskResource: async (r: unknown) => {
        // A thrown non-Error value is recorded as the class "unknown".
        if (n++ === 0) throw 'plain-string-failure';
        return { authorized: true, maskedResource: r };
      }
    };
    const fhir = {
      search: async () => ({
        entry: [{ resource: { resourceType: 'Patient', id: 'a' } }, { resource: { resourceType: 'Patient', id: 'b' } }, {}]
      })
    };
    const runner = makeRunner({ fhir, guard, audit: new AuditLogger(true), middleware, identity: identityFor(principalScopes) });

    const reply = await runner.run('fhir.search', SAMPLES['fhir.search'].args, CONNECTION);

    const body = JSON.parse(reply.content[0].text);
    expect(body).toMatchObject({ returned: 1, suppressedCount: 1 });
    const failure = records().find(r => r.operation === 'phi.masking_failure');
    expect(failure).toMatchObject({ success: false, error: 'unknown', userId: 'svc-pipeline' });
    expect(new Set(records().map(r => r.traceId)).size).toBe(1);
  });

  test('a reply hook that reports failure is audited as a failure in either family', async () => {
    const registry = new Map(TOOL_REGISTRY) as Map<string, ToolDefinition>;
    for (const name of ['fhir.capabilities', 'terminology.lookup']) {
      const def = TOOL_REGISTRY.get(name) as ToolDefinition;
      registry.set(name, {
        ...def,
        executor: (async () => SAMPLES[name].data) as ToolDefinition['executor'],
        finalize: () => ({ ok: false, denial: 'phi_denied' })
      });
    }
    const runner = makeRunner({ fhir: {}, terminology: {}, audit: new AuditLogger(true), middleware, registry, identity: identityFor(principalScopes) });

    for (const name of ['fhir.capabilities', 'terminology.lookup']) {
      lines = [];
      const reply = await runner.run(name, SAMPLES[name].args, CONNECTION);
      expect(reply).toEqual({ content: [{ type: 'text', text: 'Access denied' }], isError: true });
      const rec = records().filter(r => r.operation === name);
      expect(rec).toHaveLength(1);
      // The typed reason code is what the audit record carries.
      expect(rec[0]).toMatchObject({ success: false, error: 'phi_denied' });
    }
  });

  test('a throwing reply hook is a fixed class reply, like a throwing executor', async () => {
    const registry = new Map(TOOL_REGISTRY) as Map<string, ToolDefinition>;
    const def = TOOL_REGISTRY.get('terminology.expand') as ToolDefinition;
    registry.set('terminology.expand', {
      ...def,
      executor: (async () => SAMPLES['terminology.expand'].data) as ToolDefinition['executor'],
      finalize: () => { throw new TypeError('hook-message-marker'); }
    });
    const runner = makeRunner({ terminology: {}, audit: new AuditLogger(true), middleware, registry });
    const reply = await runner.run('terminology.expand', SAMPLES['terminology.expand'].args, CONNECTION);
    expect(reply).toEqual({ content: [{ type: 'text', text: 'Error expanding ValueSet: TypeError' }], isError: true });
    expect(lines.join('\n')).not.toContain('hook-message-marker');
  });
});

// ---------------------------------------------------------------------------
// S1 (structural)
// ---------------------------------------------------------------------------

function stripComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...sourceFiles(full));
    else if (/\.ts$/.test(name) && !name.endsWith('.d.ts')) out.push(full);
  }
  return out;
}

const FILES = sourceFiles(SRC).map(f => ({
  rel: relative(SRC, f).split(sep).join('/'),
  text: stripComments(readFileSync(f, 'utf8'))
}));
const production = FILES.filter(f => !f.rel.startsWith('tests/'));
const tests = FILES.filter(f => f.rel.startsWith('tests/') && f.rel !== SELF);

interface ImportRef { spec: string; typeOnly: boolean }

function importsOf(text: string): ImportRef[] {
  const out: ImportRef[] = [];
  const staticRe = /\b(?:import|export)\s+(type\s+)?(?:[\w*${}\s,]*?\s*from\s*)?['"]([^'"]+)['"]/g;
  for (let m = staticRe.exec(text); m; m = staticRe.exec(text)) {
    out.push({ spec: m[2], typeOnly: m[1] !== undefined });
  }
  const dynamicRe = /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (let m = dynamicRe.exec(text); m; m = dynamicRe.exec(text)) {
    out.push({ spec: m[1], typeOnly: false });
  }
  return out;
}

describe('S1 (structural): executors cannot authorize, mask or audit', () => {
  /** Modules that run as, or for, an executor: they call upstream or shape data and nothing else. */
  const EXECUTOR_MODULES = [
    'tools/fhir-tools.ts',
    'tools/terminology-tools.ts',
    'tools/reply-shaping.ts',
    'tools/tool-types.ts'
  ];
  const FORBIDDEN = /(^|\/)(security-gate|phi-guard|audit-logger|security-middleware|identity|pipeline|error-reply|phi-authorization-engine|phi-masking-engine|phi-classifier|rate-limiter)(\.js)?$/;
  /**
   * Type-only imports that are allowed despite matching FORBIDDEN, with the
   * reason. Empty on purpose: tool-types.ts carries every shared type, so no
   * executor module needs one.
   */
  const ALLOWED_TYPE_ONLY: Readonly<Record<string, Readonly<Record<string, string>>>> = {};

  test('the executor modules exist (anti-vacuity)', () => {
    for (const rel of EXECUTOR_MODULES) expect(production.some(f => f.rel === rel)).toBe(true);
  });

  test.each(EXECUTOR_MODULES)('%s imports no gate, guard, audit logger, middleware, identity or runner', rel => {
    const file = production.find(f => f.rel === rel) as { text: string };
    const offending = importsOf(file.text)
      .filter(i => FORBIDDEN.test(i.spec))
      .filter(i => !(i.typeOnly && ALLOWED_TYPE_ONLY[rel]?.[i.spec] !== undefined))
      .map(i => i.spec);
    expect(offending).toEqual([]);
  });

  test('the import scanner sees static, multi-line, re-export and dynamic imports', () => {
    const sample = [
      "import { A } from '../security/phi-guard.js';",
      "import type {",
      '  B',
      "} from './security-gate.js';",
      "export { C } from '../security/audit-logger.js';",
      "const d = import('../security/identity.js');",
      "import './side-effect.js';"
    ].join('\n');
    expect(importsOf(sample)).toEqual([
      { spec: '../security/phi-guard.js', typeOnly: false },
      { spec: './security-gate.js', typeOnly: true },
      { spec: '../security/audit-logger.js', typeOnly: false },
      { spec: './side-effect.js', typeOnly: false },
      { spec: '../security/identity.js', typeOnly: false }
    ]);
  });

  test('only the runner invokes executors, the gate, the guard and the audit helpers', () => {
    const callers = (re: RegExp) => production.filter(f => re.test(f.text)).map(f => f.rel).sort();
    expect(callers(/\.executor\s*\(/)).toEqual(['tools/pipeline.ts']);
    expect(callers(/\bauthorizeAndPrepare\s*\(/)).toEqual(['tools/pipeline.ts', 'tools/security-gate.ts']);
    expect(callers(/\.authorizeAndMaskResource\s*\(/)).toEqual(['tools/pipeline.ts']);
    expect(callers(/\.logFhirOperation\s*\(/)).toEqual(['tools/pipeline.ts']);
    expect(callers(/\.logTerminologyOperation\s*\(/)).toEqual(['tools/pipeline.ts']);
  });

  test('the composition root and both entry points never call an executor or a gate stage themselves', () => {
    for (const rel of ['core.ts', 'index.ts', 'http.ts']) {
      const text = (production.find(f => f.rel === rel) as { text: string }).text;
      expect(text).not.toMatch(/\.executor\b|authorizeAndPrepare|authorizeAndMaskResource|execute(Capabilities|Search|Read|Create|Update|Expand|Lookup|Translate)\b/);
    }
  });

  test('only the registry references the executor functions', () => {
    const refs = production
      .filter(f => /\bexecute(Capabilities|Search|Read|Create|Update|Expand|Lookup|Translate)\b/.test(f.text))
      .map(f => f.rel)
      .sort();
    expect(refs).toEqual(['tools/fhir-tools.ts', 'tools/terminology-tools.ts', 'tools/tool-registry.ts']);
  });

  test('no test of a production path invokes an executor directly', () => {
    const offenders = tests
      .filter(f => /\.executor\s*\(|\bexecute(Capabilities|Search|Read|Create|Update|Expand|Lookup|Translate)\b/.test(f.text))
      .map(f => f.rel);
    expect(offenders).toEqual([]);
  });

  test('the tool classes that owned gate, guard and audit are gone', () => {
    const offenders = FILES
      .filter(f => f.rel !== SELF)
      .filter(f => /\bnew (FhirTools|TerminologyTools)\b|\bclass (FhirTools|TerminologyTools)\b/.test(f.text))
      .map(f => f.rel);
    expect(offenders).toEqual([]);
  });

  test('every registry record declares an executor, a reply hook, an audit spec and a failure label', () => {
    for (const def of TOOL_REGISTRY.values()) {
      expect(typeof def.executor).toBe('function');
      expect(typeof def.finalize).toBe('function');
      expect(def.audit.operation).toMatch(/^[a-z]+$/);
      expect(def.failureLabel).toMatch(/^Error /);
    }
  });
});
