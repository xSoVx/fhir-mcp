import { describe, test, expect } from '@jest/globals';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createCore } from '../core.js';
import { authorizeAndPrepare, GateDependencies } from '../tools/security-gate.js';
import {
  TOOL_REGISTRY,
  ToolDefinition,
  inputSchemaFor,
  isWriteTool,
  publishedTools,
  resolvePermission
} from '../tools/tool-registry.js';
import { AuditLogger } from '../security/audit-logger.js';
import { SecurityMiddleware } from '../security/security-middleware.js';
import { StaticIdentityProvider, buildPrincipal } from '../security/identity.js';

/**
 * Task 16.3 (design findings F2 and F6, invariant S4): one registry record per
 * tool; `tools/list` is generated from the zod schema the gate enforces.
 *
 * Schema equivalence uses ajv, which is available in the workspace as a
 * transitive dependency of eslint (6.x, draft-07). It is not a declared
 * dependency of this package.
 */
const require = createRequire(import.meta.url);
// eslint-disable-next-line @typescript-eslint/no-var-requires
const Ajv = require('ajv') as new (opts?: object) => { compile(schema: object): (data: unknown) => boolean };

const SRC = join(dirname(fileURLToPath(import.meta.url)), '..');
const ENV = { FHIR_ALLOW_PUBLIC_DEMO: 'true', ENABLE_AUDIT: 'false' } as NodeJS.ProcessEnv;

const EXPECTED = [
  'fhir.capabilities',
  'fhir.search',
  'fhir.read',
  'fhir.create',
  'fhir.update',
  'terminology.expand',
  'terminology.lookup',
  'terminology.translate'
];

/**
 * Sample inputs per tool: [value, zod accepts, published JSON Schema accepts].
 * The third entry defaults to the second. It differs only for rules that JSON
 * Schema cannot express (R4 membership, search-parameter rules, write-type
 * equality and allow-list; task 16.6): the published schema is then LOOSER than
 * what the gate enforces, never stricter, so a client following `tools/list` is
 * never refused for a shape it was told is valid.
 */
const SAMPLES: Record<string, Array<[unknown, boolean, boolean?]>> = {
  'fhir.capabilities': [
    [{}, true],
    [{ baseUrl: 'https://example.org/fhir' }, true],
    [{ baseUrl: 5 }, false],
    ['x', false],
    [null, false],
    [[], false]
  ],
  'fhir.search': [
    [{ resourceType: 'Patient' }, true],
    [{ resourceType: 'Patient', params: { name: 'a', _tag: ['x', 'y'] }, count: 5, sort: 'family', elements: ['id'] }, true],
    [{ resourceType: 'NotAnR4Type' }, false, true],
    [{ resourceType: 'Patient', params: { 'bad key': 'x' } }, false, true],
    [{ resourceType: 'Patient', params: { _include: 'x' } }, false, true],
    [{ resourceType: 'Patient', params: { _count: '1001' } }, false, true],
    [{ resourceType: 'Patient', count: 1001 }, false],
    [{ resourceType: 'Patient', sort: 'a;b' }, false],
    [{ resourceType: 'Patient', elements: ['a/b'] }, false],
    [{ resourceType: 'Patient', params: { name: 1 } }, false],
    [{ resourceType: 'Patient', params: { name: [1] } }, false],
    [{ resourceType: 'Patient', params: 'name=a' }, false],
    [{ resourceType: 'Patient', count: '5' }, false],
    [{ resourceType: 'Patient', elements: 'id' }, false],
    [{ resourceType: 'Patient', elements: [1] }, false],
    [{ resourceType: 7 }, false],
    [{}, false],
    [{ count: 5 }, false]
  ],
  'fhir.read': [
    [{ resourceType: 'Patient', id: 'a1' }, true],
    [{ resourceType: 'Patient', id: 'a1', elements: ['id', 'name'] }, true],
    [{ resourceType: 'Patient' }, false],
    [{ id: 'a1' }, false],
    [{ resourceType: 'Patient', id: 1 }, false],
    [{ resourceType: 'Patient', id: 'a1', elements: 'id' }, false],
    [{ resourceType: 'Patient', id: 'a b' }, false],
    [{ resourceType: 'NotAnR4Type', id: 'a1' }, false, true]
  ],
  'fhir.create': [
    [{ resourceType: 'Observation', resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } } }, true],
    [{ resourceType: 'Observation', resource: { resourceType: 'Observation', status: 'final' } }, false, true],
    [{ resourceType: 'Observation', resource: {} }, false, true],
    [{ resourceType: 'Patient', resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } } }, false, true],
    [{ resourceType: 'Account', resource: { resourceType: 'Account' } }, false, true],
    [{ resourceType: 'Observation' }, false],
    [{ resourceType: 'Observation', resource: 'x' }, false],
    [{ resourceType: 'Observation', resource: [] }, false],
    [{ resource: {} }, false]
  ],
  'fhir.update': [
    [{ resourceType: 'Observation', id: 'o1', resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } } }, true],
    [{ resourceType: 'Observation', id: 'o1', resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } }, ifMatchVersionId: '3' }, true],
    [{ resourceType: 'Observation', id: 'o1', resource: { status: 'final' } }, false, true],
    [{ resourceType: 'Observation', id: 'a b', resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } } }, false, true],
    [{ resourceType: 'Observation', id: 'o1' }, false],
    [{ resourceType: 'Observation', resource: {} }, false],
    [{ resourceType: 'Observation', id: 'o1', resource: {}, ifMatchVersionId: 3 }, false]
  ],
  'terminology.expand': [
    [{}, true],
    [{ url: 'http://example.org/vs', filter: 'a', count: 10, offset: 0 }, true],
    [{ id: 'vs1' }, true],
    [{ count: '10' }, false],
    [{ offset: 'x' }, false],
    [{ url: 1 }, false]
  ],
  'terminology.lookup': [
    [{ system: 'http://example.org/cs', code: 'x' }, true],
    [{ system: 'http://example.org/cs' }, false],
    [{ code: 'x' }, false],
    [{ system: 1, code: 'x' }, false]
  ],
  'terminology.translate': [
    [{ code: 'x', system: 'http://example.org/cs' }, true],
    [{ code: 'x', system: 's', targetSystem: 't', conceptMapUrlOrId: 'm' }, true],
    [{ code: 'x' }, false],
    [{ system: 's' }, false],
    [{ code: 'x', system: 's', targetSystem: 1 }, false]
  ]
};

function stripComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

describe('tool registry and tools/list', () => {
  const core = createCore({ identity: 'request-scoped', env: ENV });
  const listed = core.listTools();

  test('every listed tool has a registry entry and vice versa, in the same order', () => {
    expect(listed.map((t) => t.name)).toEqual(EXPECTED);
    expect(Array.from(TOOL_REGISTRY.keys())).toEqual(EXPECTED);
    expect(core.toolNames()).toEqual(Array.from(TOOL_REGISTRY.keys()));
    for (const tool of listed) expect(TOOL_REGISTRY.has(tool.name)).toBe(true);
  });

  test('every record is complete and frozen', () => {
    for (const def of TOOL_REGISTRY.values()) {
      expect(def.description.length).toBeGreaterThan(0);
      expect(typeof def.executor).toBe('function');
      expect(typeof def.finalize).toBe('function');
      expect(def.failureLabel.length).toBeGreaterThan(0);
      expect(def.audit.operation.length).toBeGreaterThan(0);
      expect(typeof def.schema.safeParse).toBe('function');
      expect(Object.isFrozen(def)).toBe(true);
    }
  });

  test('permissions: writes need patient:write, reads depend on the resource type', () => {
    const perm = (name: string, args: unknown) => resolvePermission(TOOL_REGISTRY.get(name) as ToolDefinition, args);
    expect(perm('fhir.create', {})).toBe('patient:write');
    expect(perm('fhir.update', {})).toBe('patient:write');
    expect(isWriteTool(TOOL_REGISTRY.get('fhir.create') as ToolDefinition)).toBe(true);
    expect(isWriteTool(TOOL_REGISTRY.get('fhir.read') as ToolDefinition)).toBe(false);
    for (const name of ['terminology.expand', 'terminology.lookup', 'terminology.translate', 'fhir.capabilities']) {
      expect(perm(name, {})).toBe('none');
    }
    for (const name of ['fhir.read', 'fhir.search']) {
      expect(perm(name, { resourceType: 'Patient' })).toBe('patient:read');
      expect(perm(name, { resourceType: 'Coverage' })).toBe('restricted:read');
      // Fail closed on anything that is not an R4 type name.
      for (const bad of [undefined, null, 7, 'constructor', 'NotAnR4Type']) {
        expect(perm(name, { resourceType: bad })).toBe('restricted:read');
      }
      expect(perm(name, null)).toBe('restricted:read');
    }
  });

  test('a throwing permission function fails closed', () => {
    const def = {
      ...(TOOL_REGISTRY.get('fhir.read') as ToolDefinition),
      permission: () => {
        throw new Error('boom');
      }
    } as ToolDefinition;
    expect(resolvePermission(def, {})).toBe('restricted:read');
  });

  test('published schemas are objects without $schema and keep every description', () => {
    for (const tool of listed) {
      const schema = tool.inputSchema as Record<string, unknown>;
      expect(schema.type).toBe('object');
      expect(schema).not.toHaveProperty('$schema');
      expect(tool.description).toBe((TOOL_REGISTRY.get(tool.name) as ToolDefinition).description);
      const props = (schema.properties ?? {}) as Record<string, { description?: string }>;
      for (const [key, value] of Object.entries(props)) {
        expect(typeof value.description === 'string' && value.description.length > 0).toBe(true);
        void key;
      }
    }
  });

  test('required lists match the previously published contract', () => {
    const required = (name: string) =>
      ((listed.find((t) => t.name === name)?.inputSchema as { required?: string[] }).required ?? []);
    expect(required('fhir.capabilities')).toEqual([]);
    expect(required('fhir.search')).toEqual(['resourceType']);
    expect(required('fhir.read')).toEqual(['resourceType', 'id']);
    expect(required('fhir.create')).toEqual(['resourceType', 'resource']);
    expect(required('fhir.update')).toEqual(['resourceType', 'id', 'resource']);
    expect(required('terminology.expand')).toEqual([]);
    expect(required('terminology.lookup')).toEqual(['system', 'code']);
    expect(required('terminology.translate')).toEqual(['code', 'system']);
  });

  test('a non-object schema is refused', () => {
    const { z } = require('zod') as typeof import('zod');
    expect(() => inputSchemaFor(z.string())).toThrow(/object schema/);
  });

  test('publishedTools matches what the core lists', () => {
    expect(publishedTools()).toEqual(listed);
  });
});

describe('S4: generated JSON Schema accepts and rejects what the zod schema does', () => {
  const ajv = new Ajv({ allErrors: false });

  test('every registered tool has samples', () => {
    expect(Object.keys(SAMPLES).sort()).toEqual([...EXPECTED].sort());
  });

  for (const name of EXPECTED) {
    test(`${name}`, () => {
      const def = TOOL_REGISTRY.get(name) as ToolDefinition;
      const validate = ajv.compile(inputSchemaFor(def.schema));
      let accepted = 0;
      let rejected = 0;
      for (const [sample, expected, jsonExpected] of SAMPLES[name]) {
        const zodAccepts = def.schema.safeParse(sample).success;
        expect(zodAccepts).toBe(expected);
        expect(validate(sample)).toBe(jsonExpected ?? zodAccepts);
        // The published schema is never stricter than the enforced one.
        if (zodAccepts) expect(validate(sample)).toBe(true);
        if (zodAccepts) accepted++;
        else rejected++;
      }
      expect(accepted).toBeGreaterThan(0);
      expect(rejected).toBeGreaterThan(0);
    });
  }
});

describe('dispatch and gate read the registry', () => {
  test('unknown tool keeps the fixed message and never echoes the name', async () => {
    const core = createCore({ identity: 'request-scoped', env: ENV });
    for (const name of ['no.such.tool', 'constructor', '__proto__', 'toString']) {
      await expect(core.callTool(name, {}, { connectionId: 'c1' })).rejects.toThrow(/^Unknown tool$/);
    }
  });

  const audit = new AuditLogger(false);
  const deps = (scopes?: string): GateDependencies => ({
    identityProvider: new StaticIdentityProvider(
      scopes === undefined ? undefined : buildPrincipal('svc-registry', scopes, 'configured-service-identity', 'test')
    ),
    securityMiddleware: new SecurityMiddleware({}, audit),
    auditLogger: audit,
    auditEnabled: true
  });

  test('the gate denies a tool that is not in the registry', async () => {
    const d = await authorizeAndPrepare(
      { toolName: 'constructor' as never, connectionId: 'c1', rawArgs: {} },
      deps('system/*.read')
    );
    expect(d).toMatchObject({ allowed: false, reason: 'unknown_tool', message: 'Access denied' });
  });

  test('the gate takes the permission from the record; no caller value is needed', async () => {
    const read = { toolName: 'fhir.read' as const, connectionId: 'c1', rawArgs: { resourceType: 'Coverage', id: 'a1' } };
    expect((await authorizeAndPrepare(read, deps('system/*.read'))).reason).toBe('restricted_permission_denied');
    expect((await authorizeAndPrepare(read, deps('system/*.read x-restricted/*.read'))).allowed).toBe(true);
    const write = { toolName: 'fhir.create' as const, connectionId: 'c1', rawArgs: { resourceType: 'Observation', resource: { resourceType: 'Observation' } } };
    expect((await authorizeAndPrepare(write, deps('system/*.read'))).reason).toBe('permission_denied');
  });

  // Task 16.4: GateRequest has no permission field any more. A forged one is
  // not read, so it cannot widen or lower what the registry record demands.
  test('a forged permission on the request is ignored; the record decides', async () => {
    const forged = (permission: string) =>
      ({
        toolName: 'fhir.create',
        requiredPermission: permission,
        connectionId: 'c1',
        rawArgs: {
          resourceType: 'Observation',
          resource: { resourceType: 'Observation', status: 'final', code: { text: 'x' } }
        }
      }) as never;
    // Read-only principal, forged 'none' / 'patient:read': still denied as a write.
    for (const permission of ['none', 'patient:read']) {
      expect((await authorizeAndPrepare(forged(permission), deps('system/*.read'))).reason).toBe('permission_denied');
    }
    // Write principal, forged 'restricted:read': the record still decides, so the write is allowed.
    expect((await authorizeAndPrepare(forged('restricted:read'), deps('system/*.write'))).allowed).toBe(true);
  });

  test('invalid arguments still return the fixed message', async () => {
    const d = await authorizeAndPrepare(
      { toolName: 'terminology.lookup', connectionId: 'c1', rawArgs: { system: 1 } },
      deps()
    );
    expect(d).toMatchObject({ allowed: false, reason: 'invalid_arguments', message: 'Invalid arguments' });
  });
});

describe('hand-written tool schemas are gone (structural)', () => {
  test.each(['tools/fhir-tools.ts', 'tools/terminology-tools.ts', 'index.ts', 'http.ts', 'core.ts'])(
    '%s has no inputSchema literal or get<Name>Tool builder',
    (file) => {
      const text = stripComments(readFileSync(join(SRC, file), 'utf8'));
      expect(text).not.toMatch(/\binputSchema\b/);
      expect(text).not.toMatch(/\bget(Capabilities|Search|Read|Create|Update|Expand|Lookup|Translate)Tool\b/);
    }
  );

  test('the gate no longer holds its own schema map or write-tool list', () => {
    const text = stripComments(readFileSync(join(SRC, 'tools/security-gate.ts'), 'utf8'));
    expect(text).not.toMatch(/TOOL_SCHEMAS|WRITE_TOOLS|from '\.\/schemas\.js'/);
  });
});
