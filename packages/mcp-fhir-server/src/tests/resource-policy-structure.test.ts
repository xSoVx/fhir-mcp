import { describe, test, expect } from '@jest/globals';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Structural guard (task 16.1, design invariant S2): the resource-policy module
 * is the only reader of the per-type PHI matrix and of the registry's raw map.
 *
 * - `RESOURCE_PHI_MATRIX` no longer exists. Any appearance in code is a regression
 *   (someone rebuilt a second matrix).
 * - `R4_RESOURCES` (the raw registry map) may be read only by the registry itself,
 *   the policy module, and the files named below with a reason. Level, write and
 *   read-grant decisions elsewhere must go through `levelOf`, `isWritable` and
 *   `requiredReadGrant`. The name list `R4_RESOURCE_TYPES` and the membership
 *   predicate `isR4ResourceType` are catalogue queries, not policy, and stay open.
 */
const SRC = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Files allowed to mention `R4_RESOURCES`, by path relative to src (forward slashes). */
const ALLOWED_RAW_REGISTRY: Readonly<Record<string, string>> = {
  'types/resource-policy.ts': 'the policy module: sole production reader of the registry',
  'types/r4-resources.ts': 'defines the registry',
  'tests/resource-policy-structure.test.ts': 'this guard',
  'tests/r4-resources.test.ts':
    'the registry\'s own test: checks category, reason and writable metadata that the policy API deliberately does not expose',
  'tests/r4-masking-coverage.test.ts':
    'test-only: reads category metadata to pick representative types per category; takes no decision from it in production code'
};

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...sourceFiles(full));
    else if (/\.[cm]?[jt]s$/.test(name) && !name.endsWith('.d.ts')) out.push(full);
  }
  return out;
}

function stripComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function filesMentioning(identifier: RegExp): string[] {
  const hits: string[] = [];
  for (const full of sourceFiles(SRC)) {
    const rel = relative(SRC, full).split(sep).join('/');
    if (identifier.test(stripComments(readFileSync(full, 'utf8')))) hits.push(rel);
  }
  return hits.sort();
}

const MATRIX = /\bRESOURCE_PHI_MATRIX\b/;
const RAW_REGISTRY = /\bR4_RESOURCES\b/;

describe('resource-policy single-reader guard', () => {
  test('scans real files', () => {
    expect(sourceFiles(SRC).length).toBeGreaterThan(50);
  });

  test('RESOURCE_PHI_MATRIX is not referenced anywhere in code', () => {
    const offenders = filesMentioning(MATRIX).filter((f) => f !== 'tests/resource-policy-structure.test.ts');
    expect(offenders).toEqual([]);
  });

  test('the raw registry map is read only by the policy module, the registry and the listed tests', () => {
    const offenders = filesMentioning(RAW_REGISTRY).filter((f) => !Object.prototype.hasOwnProperty.call(ALLOWED_RAW_REGISTRY, f));
    expect(offenders).toEqual([]);
  });

  test('the allow-list has no stale entries', () => {
    const present = new Set(filesMentioning(RAW_REGISTRY));
    const stale = Object.keys(ALLOWED_RAW_REGISTRY).filter((f) => !present.has(f));
    expect(stale).toEqual([]);
  });

  test('no production file other than the policy module and the registry reads the registry', () => {
    const production = filesMentioning(RAW_REGISTRY).filter((f) => !f.startsWith('tests/'));
    expect(production).toEqual(['types/r4-resources.ts', 'types/resource-policy.ts']);
  });

  test('phi-types.ts does not import the registry or the policy (no cycle)', () => {
    const text = stripComments(readFileSync(join(SRC, 'types', 'phi-types.ts'), 'utf8'));
    expect(text).not.toMatch(/from\s+['"]\.\/(r4-resources|resource-policy)\.js['"]/);
  });

  test('the scanner flags a mention and ignores comments (self-check)', () => {
    expect(MATRIX.test(stripComments("// RESOURCE_PHI_MATRIX\nconst a = 1;"))).toBe(false);
    expect(MATRIX.test(stripComments("import { RESOURCE_PHI_MATRIX } from 'x';"))).toBe(true);
    expect(RAW_REGISTRY.test(stripComments("R4_RESOURCES[type].phiLevel"))).toBe(true);
    expect(RAW_REGISTRY.test(stripComments("R4_RESOURCE_TYPES"))).toBe(false);
  });
});
