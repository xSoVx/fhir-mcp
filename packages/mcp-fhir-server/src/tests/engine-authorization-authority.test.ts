import { describe, test, expect } from '@jest/globals';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PHILevel } from '../types/phi-types.js';
import {
  MODES,
  SAMPLE_TYPES,
  GATE_GRANTED_SETS,
  observeEngine,
  observationKey,
  EngineObservation
} from './fixtures/engine-authz-observe.js';

/**
 * Task 16.1 (F4, design invariant S3): the gate is the only authorization
 * authority; PHIAuthorizationEngine decides what to MASK, never who may read.
 */
const HERE = dirname(fileURLToPath(import.meta.url));
const recorded = new Map<string, EngineObservation>(
  JSON.parse(readFileSync(join(HERE, 'fixtures', 'engine-authz-characterization.json'), 'utf8')) as Array<
    [string, EngineObservation]
  >
);

describe('engine characterization: a Principal with only gate-granted permissions', () => {
  test('the recording covers every mode, sample type and gate-grantable permission set', () => {
    expect(recorded.size).toBe(MODES.length * SAMPLE_TYPES.length * GATE_GRANTED_SETS.length);
    const outcomes = new Set([...recorded.values()].map((o) => `${o.allowed}:${o.reason}`));
    // Both allow and several deny reasons occur, so the comparison is not vacuous.
    expect(outcomes.has('true:undefined')).toBe(true);
    expect(outcomes.has('false:PHI_PROTECTION_ENABLED')).toBe(true);
    expect(outcomes.has('false:RESTRICTED_RESOURCE')).toBe(true);
  });

  for (const mode of MODES) {
    for (const type of SAMPLE_TYPES) {
      test(`${mode} / ${type}: decisions and masking rules are unchanged for every permission set`, async () => {
        for (const set of GATE_GRANTED_SETS) {
          const key = observationKey(mode, type, set.label);
          expect({ key, observed: await observeEngine(mode, type, set.permissions) }).toEqual({
            key,
            observed: recorded.get(key)
          });
        }
      });
    }
  }
});

describe('engine no longer has independent grant routes', () => {
  const identifiable = 'Patient';
  const restricted = 'Coverage';

  const deniedPatient = (extra: Record<string, unknown>) => observeEngine('strict', identifiable, [], extra);
  const deniedRestricted = (extra: Record<string, unknown>) => observeEngine('strict', restricted, [], extra);

  test('role clinician no longer grants patient-level access', async () => {
    const r = await deniedPatient({ roles: ['clinician'] });
    expect(r).toMatchObject({ allowed: false, reason: 'PHI_PROTECTION_ENABLED' });
  });

  test('role admin grants neither patient-level nor restricted access', async () => {
    expect(await deniedPatient({ roles: ['admin'] })).toMatchObject({ allowed: false });
    expect(await deniedRestricted({ roles: ['admin'] })).toMatchObject({ allowed: false, reason: 'RESTRICTED_RESOURCE' });
  });

  test('phiAccessLevel grants nothing, at either level', async () => {
    expect(await deniedPatient({ phiAccessLevel: PHILevel.IDENTIFIABLE })).toMatchObject({ allowed: false });
    expect(await deniedPatient({ phiAccessLevel: PHILevel.RESTRICTED })).toMatchObject({ allowed: false });
    expect(await deniedRestricted({ phiAccessLevel: PHILevel.RESTRICTED })).toMatchObject({ allowed: false });
  });

  test('the permissions patient:* and admin:* grant nothing: only the gate-granted names count', async () => {
    const patientStar = await observeEngine('strict', identifiable, ['patient:*']);
    const adminStar = await observeEngine('strict', restricted, ['admin:*']);
    expect(patientStar).toMatchObject({ allowed: false, reason: 'PHI_PROTECTION_ENABLED' });
    expect(adminStar).toMatchObject({ allowed: false, reason: 'RESTRICTED_RESOURCE' });
  });

  test('the real grants still work, with roles and phiAccessLevel present or not', async () => {
    const plain = await observeEngine('strict', identifiable, ['patient:read']);
    const noisy = await observeEngine('strict', identifiable, ['patient:read'], {
      roles: ['clinician', 'admin'],
      phiAccessLevel: PHILevel.RESTRICTED
    });
    expect(plain).toMatchObject({ allowed: true, requiresMasking: true });
    expect(noisy).toEqual(plain);
    expect(await observeEngine('strict', restricted, ['restricted:read'])).toMatchObject({ allowed: true, requiresMasking: true });
  });
});

describe('structural: no grant route other than the gate-granted permissions', () => {
  const SRC = join(HERE, '..');
  const engine = readFileSync(join(SRC, 'security', 'phi-authorization-engine.ts'), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1');

  test('the engine reads no role, no phiAccessLevel and no wildcard permission', () => {
    expect(engine).not.toMatch(/\.roles\b/);
    expect(engine).not.toMatch(/phiAccessLevel/);
    expect(engine).not.toMatch(/['"]admin(:\*)?['"]/);
    expect(engine).not.toMatch(/['"]clinician['"]/);
    expect(engine).not.toMatch(/['"]patient:\*['"]/);
  });

  test('no production code outside the engine grants a role, phiAccessLevel or wildcard permission', () => {
    const offenders: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        if (statSync(full).isDirectory()) {
          if (name === 'tests') continue;
          walk(full);
          continue;
        }
        if (!/\.[cm]?ts$/.test(name) || name.endsWith('.d.ts') || /\.test\.ts$/.test(name)) continue;
        const rel = relative(SRC, full).split(sep).join('/');
        const text = readFileSync(full, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
        if (/roles\s*:\s*\[\s*['"]/.test(text) || /phiAccessLevel\s*:/.test(text.replace(/phiAccessLevel\?\s*:\s*PHILevel/, ''))) {
          offenders.push(rel);
        }
      }
    };
    walk(SRC);
    expect(offenders).toEqual([]);
  });
});
