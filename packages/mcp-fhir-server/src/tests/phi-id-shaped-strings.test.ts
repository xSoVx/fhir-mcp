import { describe, test, expect } from '@jest/globals';
import { PHIMaskingEngine } from '../security/phi-masking-engine.js';
import { CANARY } from './fixtures/canary.js';

/**
 * Value-level pass: nine-digit runs inside label-like strings are redacted,
 * everything else is left alone. The only nine-digit value used is the canary.
 */
const mask = <T>(resource: T): T =>
  new PHIMaskingEngine({ sessionKey: Buffer.alloc(32, 7) }).applyMasking(resource, []);

describe('ID-shaped value pass', () => {
  test('redacts the canary in a Coding-shaped display (ValueSet concept) and keeps the rest', () => {
    const out = mask({
      resourceType: 'ValueSet',
      compose: { include: [{ system: 'http://loinc.org', concept: [{ code: '718-7', display: `Hemoglobin for ${CANARY}` }] }] }
    });
    const concept = out.compose.include[0].concept[0];
    expect(JSON.stringify(out)).not.toContain(CANARY);
    expect(concept.code).toBe('718-7');
    expect(concept.display).toBe('Hemoglobin for [REDACTED-ID]');
    expect(out.compose.include[0].system).toBe('http://loinc.org');
  });

  test('redacts inside arrays of strings', () => {
    const out = mask({ resourceType: 'Foo', alias: [`x ${CANARY} y`, 'plain'] });
    expect(out.alias).toEqual(['x [REDACTED-ID] y', 'plain']);
  });

  test.each([
    ['Hemoglobin'],
    ['Systolic blood pressure 120/80'],
    ['Glucose 5.4 mmol/L'],
    ['Accession 1234567890'], // 10 digits: not ID-shaped
    ['Batch 12345678'] // 8 digits: not ID-shaped
  ])('leaves ordinary display %j unchanged', (display) => {
    const resource = { resourceType: 'ValueSet', compose: { include: [{ concept: [{ code: 'c', display }] }] } };
    expect(mask(resource).compose.include[0].concept[0].display).toBe(display);
  });

  test('leaves technical elements alone even when they hold a nine-digit run', () => {
    // A 9-digit SNOMED-style code and a numeric OID-ish url are terminology, not PHI.
    const resource = {
      resourceType: 'ValueSet',
      url: `http://example.org/vs/${CANARY}`,
      compose: { include: [{ system: 'http://snomed.info/sct', concept: [{ code: CANARY, display: 'Term' }] }] }
    };
    const out = mask(resource);
    expect(out.url).toBe(resource.url);
    expect(out.compose.include[0].concept[0].code).toBe(CANARY);
    expect(out.compose.include[0].concept[0].display).toBe('Term');
  });

  test('identifier values still tokenise from the real value (distinct ids stay distinct)', () => {
    const out = mask({
      resourceType: 'Foo',
      a: { system: 's', value: CANARY },
      b: { system: 's', value: 'OTHER-ID' }
    });
    expect(out.a.value).toMatch(/^PT_/);
    expect(out.b.value).toMatch(/^PT_/);
    expect(out.a.value).not.toBe(out.b.value);
  });
});
