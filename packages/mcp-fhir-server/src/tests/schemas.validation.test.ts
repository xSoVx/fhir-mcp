import { describe, test, expect } from '@jest/globals';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { z } from 'zod';
import { checkBodyLimits } from '../tools/body-limits.js';
import { denialReasonFor } from '../tools/validation-reasons.js';
import {
  FhirCreateSchema,
  FhirReadSchema,
  FhirSearchSchema,
  FhirUpdateSchema,
  scalarSearchParamsSchema,
  searchParamsSchema
} from '../tools/schemas.js';

/**
 * Task 16.6: the former InputValidator tests, ported to the zod schemas that
 * are now the one argument validator (plus `checkBodyLimits`, the pre-parse
 * size and depth bound). Every case of input-validator.test.ts and of the
 * "Input Validation" block of security-integration.test.ts is kept.
 */

const SRC = join(dirname(fileURLToPath(import.meta.url)), '..');

const messages = (r: { success: boolean; error?: z.ZodError }): string[] =>
  r.success ? [] : (r.error as z.ZodError).issues.map((i) => i.message);

describe('search parameters (zod rules)', () => {
  const scalar = scalarSearchParamsSchema();

  test('rejects malformed keys without echoing them', () => {
    const result = scalar.safeParse({ 'bad key!': 'x', '__proto__x': 'y' });
    expect(result.success).toBe(false);
    const msgs = messages(result);
    expect(msgs.length).toBe(2);
    expect(msgs.every((e) => e === 'Unrecognized search parameter')).toBe(true);
  });

  test.each(['_include', '_revinclude', '_has', '_filter'])('rejects %s by default', (key) => {
    const result = scalar.safeParse({ [key]: 'x' });
    expect(result.success).toBe(false);
    expect(messages(result)).toEqual(['Search parameter not permitted']);
    expect(searchParamsSchema().safeParse({ [key]: 'x' }).success).toBe(false);
  });

  test.each(['_include', '_revinclude', '_has', '_filter'])('accepts %s when enabled', (key) => {
    expect(scalarSearchParamsSchema({ allowAdvancedSearchParams: true }).safeParse({ [key]: 'x' }).success).toBe(true);
    expect(searchParamsSchema({ allowAdvancedSearchParams: true }).safeParse({ [key]: 'x' }).success).toBe(true);
  });

  test('caps _count at 1000', () => {
    expect(scalar.safeParse({ _count: 1000 }).success).toBe(true);
    expect(scalar.safeParse({ _count: 1001 }).success).toBe(false);
    expect(scalar.safeParse({ _count: 0 }).success).toBe(false);
    // The tool schema carries _count as a string; the same bound applies.
    expect(searchParamsSchema().safeParse({ _count: '1000' }).success).toBe(true);
    expect(searchParamsSchema().safeParse({ _count: '1001' }).success).toBe(false);
  });

  test('bounds values to short scalars or arrays of scalars', () => {
    expect(scalar.safeParse({ a: 'x'.repeat(501) }).success).toBe(false);
    expect(scalar.safeParse({ a: { nested: 1 } }).success).toBe(false);
    expect(scalar.safeParse({ a: ['x', 2, true] }).success).toBe(true);
    expect(scalar.safeParse({ a: new Array(101).fill('x') }).success).toBe(false);
  });

  test('validates _elements entries', () => {
    expect(scalar.safeParse({ _elements: ['name', 'a.b'] }).success).toBe(true);
    expect(scalar.safeParse({ _elements: ['name', '../x'] }).success).toBe(false);
  });

  test('validates _sort', () => {
    expect(scalar.safeParse({ _sort: '-family,given' }).success).toBe(true);
    expect(scalar.safeParse({ _sort: 'a;b' }).success).toBe(false);
  });
});

describe('tool argument schemas', () => {
  test('fhir.search validates params and elements and returns the validated copy', () => {
    const ok = FhirSearchSchema.safeParse({
      resourceType: 'Patient',
      params: { family: 'Doe' },
      elements: ['name']
    });
    expect(ok.success).toBe(true);
    expect((ok.data as { params: unknown }).params).toEqual({ family: 'Doe' });

    expect(FhirSearchSchema.safeParse({ resourceType: 'Patient', params: { _include: 'x' } }).success).toBe(false);
    expect(FhirSearchSchema.safeParse({ resourceType: 'Patient', elements: ['name', 'a/b'] }).success).toBe(false);
  });

  test('fhir.search enforces count bounds and resource type', () => {
    expect(FhirSearchSchema.safeParse({ resourceType: 'Patient', count: 1000 }).success).toBe(true);
    for (const count of [0, 1001, 1.5, -1]) {
      expect(FhirSearchSchema.safeParse({ resourceType: 'Patient', count }).success).toBe(false);
    }
    for (const resourceType of ['InvalidResourceType', 'constructor', '__proto__', 'patient', '']) {
      expect(FhirSearchSchema.safeParse({ resourceType }).success).toBe(false);
    }
  });

  test('fhir.read validates elements entries and the id rule', () => {
    expect(FhirReadSchema.safeParse({ resourceType: 'Patient', id: 'abc', elements: ['bad path'] }).success).toBe(false);
    expect(FhirReadSchema.safeParse({ resourceType: 'Patient', id: 'abc', elements: ['a.b'] }).success).toBe(true);
    for (const id of ['', 'a b', 'a/b', 'x'.repeat(65), 'a;b']) {
      expect(FhirReadSchema.safeParse({ resourceType: 'Patient', id }).success).toBe(false);
    }
    for (const id of ['a', 'a_b-c.1', 'x'.repeat(64)]) {
      expect(FhirReadSchema.safeParse({ resourceType: 'Patient', id }).success).toBe(true);
    }
  });

  test('a read of any R4 type is shape-valid; names outside R4 are not', () => {
    expect(FhirReadSchema.safeParse({ resourceType: 'Coverage', id: 'a1' }).success).toBe(true);
    expect(FhirReadSchema.safeParse({ resourceType: 'NotAnR4Type', id: 'a1' }).success).toBe(false);
  });

  test('should leave clinical text unaltered', () => {
    const resource = {
      resourceType: 'Patient',
      name: [{ given: ["O'Brien; \\ /* note */"], family: 'Doe' }]
    };
    const result = FhirCreateSchema.safeParse({ resourceType: 'Patient', resource });
    expect(result.success).toBe(true);
    const parsed = result.data as unknown as { resource: { name: Array<{ given: string[] }> } };
    expect(parsed.resource.name[0].given[0]).toBe("O'Brien; \\ /* note */");
  });

  test('should not apply a SQL deny-list to FHIR REST parameters', () => {
    const result = FhirSearchSchema.safeParse({ resourceType: 'Patient', params: { name: "O'Brien; select" } });
    expect(result.success).toBe(true);
    expect(result.data?.params.name).toBe("O'Brien; select");
  });

  test('should validate FHIR search parameters correctly', () => {
    const result = FhirSearchSchema.safeParse({ resourceType: 'Patient', params: { given: 'John', family: 'Doe' } });
    expect(result.success).toBe(true);
  });

  test('parsing keeps no state between calls', () => {
    const input = { resourceType: 'Patient', resource: { resourceType: 'Patient' } };
    const a = FhirCreateSchema.safeParse(input).data;
    const b = FhirCreateSchema.safeParse(input).data;
    expect(a).toEqual(b);
    expect(a).not.toBe(b);
  });
});

describe('write rules (create and update)', () => {
  const create = (resourceType: string, body: Record<string, unknown>) => ({ resourceType, resource: body });
  const reasonOf = (schema: z.ZodType, input: unknown) => {
    const r = schema.safeParse(input);
    return r.success ? 'accepted' : denialReasonFor(r.error);
  };
  const obs = { status: 'final', code: { text: 'x' } };

  test('codes: missing, mismatch, not allowed, generic', () => {
    expect(reasonOf(FhirCreateSchema, create('Observation', { ...obs }))).toBe('resource_type_missing');
    expect(reasonOf(FhirCreateSchema, create('Observation', { resourceType: 7, ...obs }))).toBe('resource_type_missing');
    expect(reasonOf(FhirCreateSchema, create('Patient', { resourceType: 'Observation', ...obs }))).toBe('resource_type_mismatch');
    expect(reasonOf(FhirCreateSchema, create('Bogus', { resourceType: 'Bogus' }))).toBe('resource_type_not_allowed');
    // A real R4 type that is not write-allowed.
    expect(reasonOf(FhirCreateSchema, create('Account', { resourceType: 'Account' }))).toBe('resource_type_not_allowed');
    expect(reasonOf(FhirCreateSchema, create('Observation', { resourceType: 'Observation', status: 'final' }))).toBe('invalid_arguments');
    expect(reasonOf(FhirCreateSchema, create('Observation', { resourceType: 'Observation', ...obs }))).toBe('accepted');
    // Structure fails first.
    expect(reasonOf(FhirCreateSchema, { resourceType: 'Observation', resource: 'x' })).toBe('invalid_arguments');
  });

  test('body rules: id shape, Patient.name array, Observation status and code', () => {
    expect(FhirCreateSchema.safeParse(create('Patient', { resourceType: 'Patient', id: 'bad id' })).success).toBe(false);
    expect(FhirCreateSchema.safeParse(create('Patient', { resourceType: 'Patient', id: 'ok-1' })).success).toBe(true);
    expect(FhirCreateSchema.safeParse(create('Patient', { resourceType: 'Patient', name: { family: 'x' } })).success).toBe(false);
    expect(FhirCreateSchema.safeParse(create('Observation', { resourceType: 'Observation', code: { text: 'x' } })).success).toBe(false);
  });

  test('update requires a valid id and the same type rules', () => {
    const body = { resourceType: 'Observation', ...obs };
    const base = { resourceType: 'Observation', resource: body };
    expect(FhirUpdateSchema.safeParse({ ...base, id: 'o1' }).success).toBe(true);
    for (const id of ['', 'a b', 'x'.repeat(65)]) {
      expect(FhirUpdateSchema.safeParse({ ...base, id }).success).toBe(false);
    }
    // Type mismatch outranks a bad id, as the gate always did.
    expect(reasonOf(FhirUpdateSchema, { resourceType: 'Patient', id: 'a b', resource: body })).toBe('resource_type_mismatch');
  });

  test('failure messages are fixed text and never carry the rejected values', () => {
    const marker = 'hostile-marker-value';
    const r = FhirCreateSchema.safeParse(create(marker, { resourceType: marker }));
    expect(r.success).toBe(false);
    expect(messages(r).every((m) => !m.includes(marker))).toBe(true);
    const s = FhirSearchSchema.safeParse({ resourceType: marker, params: { [marker + ' !']: marker } });
    expect(messages(s).every((m) => !m.includes(marker))).toBe(true);
  });
});

describe('body limits (before parsing)', () => {
  test('rejects oversized and over-deep bodies', () => {
    const big = { resource: { resourceType: 'Patient', text: 'x'.repeat(500) } };
    expect(checkBodyLimits(big, { maxBytes: 200, maxDepth: 5 })).toBe('body_too_large');

    let deep: any = { resourceType: 'Patient' };
    for (let i = 0; i < 10; i++) deep = { child: deep };
    expect(checkBodyLimits({ resource: deep }, { maxBytes: 200, maxDepth: 5 })).toBe('body_too_deep');
  });

  test('rejects cyclic bodies', () => {
    const cyclic: any = { resourceType: 'Patient' };
    cyclic.self = cyclic;
    expect(checkBodyLimits(cyclic)).not.toBeNull();
  });

  test('should reject bodies above the size limit instead of truncating', () => {
    const body = { resourceType: 'Patient', name: [{ given: ['A'.repeat(5000)], family: 'Doe' }] };
    expect(checkBodyLimits(body, { maxBytes: 1000 })).toBe('body_too_large');
  });

  test('defaults are 1 MiB and depth 32', () => {
    expect(checkBodyLimits({ a: 'x'.repeat(1024 * 1024) })).toBe('body_too_large');
    expect(checkBodyLimits({ a: 'x'.repeat(1000) })).toBeNull();
    let nest: any = {};
    for (let i = 0; i < 31; i++) nest = { n: nest };
    expect(checkBodyLimits(nest)).toBeNull();
    expect(checkBodyLimits({ n: nest })).toBe('body_too_deep');
  });

  test('non-objects have nothing to bound', () => {
    for (const v of [null, undefined, 1, 'x', true]) expect(checkBodyLimits(v)).toBeNull();
  });
});

describe('one validation system (structural)', () => {
  const walk = (dir: string): string[] =>
    readdirSync(dir).flatMap((name) => {
      const p = join(dir, name);
      return statSync(p).isDirectory() ? (name === 'tests' ? [] : walk(p)) : p.endsWith('.ts') ? [p] : [];
    });
  const sources = walk(SRC);
  const strip = (t: string) => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');

  test('no source imports joi or the removed InputValidator', () => {
    for (const file of sources) {
      const text = strip(readFileSync(file, 'utf8'));
      expect(text).not.toMatch(/from\s+['"]joi['"]/);
      expect(text).not.toMatch(/input-validator/);
      expect(text).not.toMatch(/\bInputValidator\b/);
    }
  });

  test('the element-name pattern is defined once', () => {
    const defs = sources.filter((f) => /\[a-zA-Z\]\[a-zA-Z0-9\]\*\(\\\.\[a-zA-Z\]/.test(readFileSync(f, 'utf8')));
    expect(defs.map((f) => f.slice(SRC.length).replace(/\\/g, '/'))).toEqual(['/providers/url-safety.ts']);
  });

  test('the middleware does not validate input', () => {
    const text = strip(readFileSync(join(SRC, 'security/security-middleware.ts'), 'utf8'));
    expect(text).not.toMatch(/validat(e|ion)Api|validatedInput|enableInputValidation/);
  });

  test('joi is not a dependency of the server package', () => {
    const pkg = JSON.parse(readFileSync(join(SRC, '..', 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
    };
    expect(pkg.dependencies).not.toHaveProperty('joi');
  });
});
