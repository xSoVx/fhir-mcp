import { describe, test, expect } from '@jest/globals';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { R4_RESOURCE_TYPES } from '../types/r4-resources.js';
import { levelOf, isWritable, requiredReadGrant } from '../types/resource-policy.js';
import {
  observeType,
  observeNonString,
  nonStringKey,
  UNKNOWN_NAMES,
  NON_STRING_VALUES,
  TypeObservation,
  NonStringObservation
} from './fixtures/resource-policy-observe.js';

/**
 * CHARACTERIZATION of the per-resource-type decisions (task 16.1, F3).
 *
 * The fixture was generated from the code as it stood BEFORE the six scattered
 * `matrix[type] || RESTRICTED` lookups were replaced by the resource-policy
 * module. Every surface that decides something per resource type is observed
 * for all 146 R4 types, for unknown and prototype-shaped names, and for
 * non-string values:
 *   - the grant FhirTools asks the gate for (readPermissionFor) and the read
 *     check on the suppressed-count branch (principalMayReadType),
 *   - the gate's allow/deny outcome and the level it hands to the middleware,
 *   - the classifier's level and risk score (both of its lookup sites),
 *   - the default nested masking rule resolver's level,
 *   - the audit logger's resource-type allow-listing,
 *   - the read and write allow-lists.
 * If any entry changes, an allow or deny outcome changed: that is a defect in
 * the refactor, not a reason to regenerate the fixture.
 */
type Fixture = {
  known: Array<[string, TypeObservation]>;
  unknown: Array<[string, TypeObservation]>;
  nonString: Array<[string, NonStringObservation]>;
};

const fixture: Fixture = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'resource-policy-characterization.json'), 'utf8')
) as Fixture;

describe('resource policy characterization', () => {
  test('the fixture covers exactly the 146 R4 types', () => {
    expect(fixture.known).toHaveLength(146);
    expect(fixture.known.map(([t]) => t).sort()).toEqual([...R4_RESOURCE_TYPES].sort());
    expect(fixture.unknown.map(([t]) => t)).toEqual([...UNKNOWN_NAMES]);
    expect(fixture.nonString).toHaveLength(NON_STRING_VALUES.length);
  });

  test('the fixture is not vacuous: every grant, level and write outcome occurs', () => {
    const grants = new Set(fixture.known.map(([, o]) => o.readGrant));
    const levels = new Set(fixture.known.map(([, o]) => o.resolverLevel));
    expect([...grants].sort()).toEqual(['patient:read', 'restricted:read']);
    expect([...levels].sort()).toEqual(['identifiable', 'minimal', 'none', 'restricted']);
    expect(fixture.known.filter(([, o]) => o.writable)).toHaveLength(20);
  });

  test.each(fixture.known.map(([t]) => t))('known type %s keeps every observed decision', async (type) => {
    const expected = fixture.known.find(([t]) => t === type)![1];
    expect(await observeType(type)).toEqual(expected);
  });

  test.each(fixture.unknown.map(([t]) => t))('unknown name %j stays fail-closed with unchanged outcomes', async (name) => {
    const expected = fixture.unknown.find(([t]) => t === name)![1];
    const actual = await observeType(name);
    expect(actual).toEqual(expected);
    // Independent of the recording: an unknown name is RESTRICTED everywhere.
    expect(actual.readGrant).toBe('restricted:read');
    expect(actual.resolverLevel).toBe('restricted');
    // Task 16.6: the schema stage (the one validator) refuses a name outside R4
    // for a principal holding both grants, so it never reaches the middleware
    // (before 16.6 this fixture recorded `allowed` because its capturing
    // middleware stub skipped validation; the real middleware denied it).
    // Without the restricted grant it is refused for permission first, as before.
    expect(actual.gateBothAllowed).toBe('denied:invalid_arguments');
    expect(actual.gatePatientOnlyAllowed).toBe('denied:restricted_permission_denied');
    expect(actual.readable).toBe(false);
    expect(actual.writable).toBe(false);
  });

  test.each(NON_STRING_VALUES.map((v) => nonStringKey(v)))('non-string value %s stays fail-closed', (key) => {
    const value = NON_STRING_VALUES.find((v) => nonStringKey(v) === key);
    const expected = fixture.nonString.find(([k]) => k === key)![1];
    const actual = observeNonString(value);
    expect(actual).toEqual(expected);
    expect(actual.readGrant).toBe('restricted:read');
    expect(actual.resolverLevel).toBe('restricted');
    expect(actual.writable).toBe(false);
  });

  test('requiredReadGrant, levelOf and isWritable reproduce the recorded mapping for every known and unknown name', () => {
    for (const [type, observed] of [...fixture.known, ...fixture.unknown]) {
      expect({ type, grant: requiredReadGrant(type), level: levelOf(type), writable: isWritable(type) }).toEqual({
        type,
        grant: observed.readGrant,
        level: observed.resolverLevel,
        writable: observed.writable
      });
    }
  });

  test.each(NON_STRING_VALUES.map((v) => nonStringKey(v)))('policy functions fail closed on non-string %s', (key) => {
    const value = NON_STRING_VALUES.find((v) => nonStringKey(v) === key);
    expect(levelOf(value)).toBe('restricted');
    expect(requiredReadGrant(value)).toBe('restricted:read');
    expect(isWritable(value)).toBe(false);
  });});
