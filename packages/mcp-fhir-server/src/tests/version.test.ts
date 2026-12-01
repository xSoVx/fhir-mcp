import { describe, test, expect } from '@jest/globals';
import { readFileSync } from 'node:fs';
import { SERVER_VERSION } from '../version.js';

const readJson = (rel: string): Record<string, any> =>
  JSON.parse(readFileSync(new URL(rel, import.meta.url), 'utf8'));
const readText = (rel: string): string => readFileSync(new URL(rel, import.meta.url), 'utf8');

describe('single-sourced version (Requirement 11.1, 11.2)', () => {
  test('SERVER_VERSION equals package.json version', () => {
    expect(SERVER_VERSION).toBe(readJson('../../package.json').version);
  });

  test('server.json manifest versions agree with package.json', () => {
    const manifest = readJson('../../../../server.json');
    expect(manifest.version).toBe(SERVER_VERSION);
    expect(manifest.packages[0].version).toBe(SERVER_VERSION);
  });

  test('core.ts and index.ts use SERVER_VERSION, not a version literal', () => {
    // core.ts builds the MCP Server for both entry points (task 16.2); http.ts no longer names a version.
    for (const f of ['../core.ts', '../index.ts', '../http.ts']) {
      if (f === '../http.ts') {
        expect(readText(f)).not.toMatch(/version:\s*'\d+\.\d+\.\d+'/);
        continue;
      }
      const src = readText(f);
      expect(src).toContain('SERVER_VERSION');
      expect(src).not.toMatch(/version:\s*'\d+\.\d+\.\d+'/);
    }
  });

  test('CHANGELOG has a dated entry for the published version', () => {
    const log = readText('../../../../CHANGELOG.md');
    const escaped = SERVER_VERSION.replace(/\./g, '\\.');
    expect(log).toMatch(new RegExp(`^## \\[${escaped}\\] - \\d{4}-\\d{2}-\\d{2}$`, 'm'));
  });
});
