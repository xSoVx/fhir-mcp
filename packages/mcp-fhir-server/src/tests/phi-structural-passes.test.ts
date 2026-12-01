import { describe, test, expect } from '@jest/globals';
import { PHIMaskingEngine } from '../security/phi-masking-engine.js';

/**
 * H-7 / L-8 structural passes (requirements 4.4, 4.5, 4.6, 4.15).
 * Every value below is synthetic. The canary is deliberately non-numeric.
 */
const CANARY = 'CANARY-ZEBRA-QUARTZ';
const engine = (safeHarbor = false): PHIMaskingEngine =>
  new PHIMaskingEngine({ sessionKey: Buffer.alloc(32, 7), safeHarbor });
const mask = (resource: unknown, safeHarbor = false): unknown =>
  engine(safeHarbor).applyMasking(resource, []);
const text = (value: unknown): string => JSON.stringify(value);

describe('identifier-shaped pass (4.4)', () => {
  test.each([
    ['groupIdentifier', { resourceType: 'ServiceRequest', requisition: { system: 'urn:x', value: CANARY } }],
    ['requisition', { resourceType: 'ServiceRequest', requisition: { use: 'official', value: CANARY } }],
    ['deep, unknown element name', { resourceType: 'Foo', a: [{ b: { c: { type: { coding: [{ code: 'MR' }] }, value: CANARY } } }] }],
    ['telecom-shaped', { resourceType: 'Foo', telecom: [{ system: 'email', value: CANARY, use: 'home' }] }]
  ])('%s: canary is gone and an opaque token remains', (_name, resource) => {
    const out = text(mask(resource));
    expect(out).not.toContain(CANARY);
    expect(out).toContain('PT_');
  });

  test('is deterministic within a session and idempotent', () => {
    const e = engine();
    const input = { resourceType: 'Foo', x: { system: 's', value: CANARY } };
    const once = e.applyMasking(input, []);
    const twice = e.applyMasking(once, []);
    expect(twice.x).toEqual(once.x);
    expect(e.applyMasking(input, []).x).toEqual(once.x);
  });

  test('leaves Quantity and Coding untouched', () => {
    const resource = {
      resourceType: 'Observation',
      valueQuantity: { value: 5.4, unit: 'mmol/L', system: 'http://unitsofmeasure.org', code: 'mmol/L' },
      code: { coding: [{ system: 'http://loinc.org', code: 'abc', display: 'Hemoglobin' }] }
    };
    const out = mask(resource) as typeof resource;
    expect(out.valueQuantity).toEqual(resource.valueQuantity);
    expect(out.code.coding[0].display).toBe('Hemoglobin');
  });
});

describe('bare-reference pass (4.5)', () => {
  test.each([
    ['requester.identifier', { resourceType: 'ServiceRequest', requester: { identifier: { value: CANARY }, display: CANARY } }],
    ['basedOn[].identifier', { resourceType: 'ServiceRequest', basedOn: [{ identifier: { value: CANARY } }] }],
    ['non-string reference', { resourceType: 'Foo', author: { reference: 42, display: CANARY, identifier: { value: CANARY } } }]
  ])('%s: identifier and display are removed', (_name, resource) => {
    expect(text(mask(resource))).not.toContain(CANARY);
  });

  test('keeps the type on a bare reference', () => {
    const out = mask({ resourceType: 'Foo', who: { type: 'Practitioner', display: CANARY } }) as { who: unknown };
    expect(out.who).toEqual({ type: 'Practitioner' });
  });
});

describe('free-text extension (4.6)', () => {
  test('removes patientInstruction, conclusion, summary, notes and string valueString', () => {
    const resource = {
      resourceType: 'Foo',
      patientInstruction: CANARY,
      conclusion: CANARY,
      summary: CANARY,
      notes: CANARY,
      valueString: CANARY,
      component: [{ valueString: CANARY }]
    };
    const out = mask(resource);
    expect(text(out)).not.toContain(CANARY);
  });

  test('does not remove non-string values or controlled value[x]', () => {
    const out = mask({
      resourceType: 'Foo',
      valueCode: 'final',
      valueBoolean: true,
      summary: { coding: [{ system: 's', code: 'c', display: 'Label' }] }
    }) as Record<string, unknown>;
    expect(out.valueCode).toBe('final');
    expect(out.valueBoolean).toBe(true);
    expect(text(out.summary)).toContain('Label');
  });
});

describe('Safe Harbor (4.15)', () => {
  const patient = {
    resourceType: 'Patient',
    birthDate: '1980-05-17',
    deceasedBoolean: true,
    deceasedDateTime: '2020-01-02T03:04:05Z',
    multipleBirthInteger: 2,
    _deceasedDateTime: { extension: [] },
    nested: { when: '2019-06-30T10:00:00+02:00', month: '2018-03', note: 'kept' }
  };

  test('off by default: dates and deceased/multipleBirth are untouched', () => {
    const out = mask(patient) as Record<string, unknown>;
    expect(out.birthDate).toBe('1980-05-17');
    expect(out.deceasedBoolean).toBe(true);
    expect(out.multipleBirthInteger).toBe(2);
  });

  test('on: dates become years and deceased*/multipleBirth* are removed', () => {
    const out = mask(patient, true) as Record<string, unknown>;
    expect(out.birthDate).toBe('1980');
    expect(out.nested).toEqual({ when: '2019', month: '2018', note: 'kept' });
    for (const key of Object.keys(out)) {
      expect(key.startsWith('deceased')).toBe(false);
      expect(key.startsWith('_deceased')).toBe(false);
      expect(key.startsWith('multipleBirth')).toBe(false);
    }
  });
});
