// Run with: node --test scripts/verify-publish-readiness.test.mjs
// Fixtures are assembled at runtime so this file holds no sensitive-looking literal.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  checkClaudeLocalUntracked,
  checkPackContents,
  checkSensitiveStrings,
  checkVersionAgreement,
  extractCanaryLiterals,
  scanText
} from './verify-publish-readiness.mjs';

const goodPack = ['package.json', 'README.md', 'LICENSE', 'dist/index.js', 'dist/index.d.ts', 'dist/security/x.js'];

test('pack: clean tarball passes', () => {
  assert.deepEqual(checkPackContents(goodPack), []);
});

test('pack: flags test output, maps, sources and missing required files', () => {
  const problems = checkPackContents(['package.json', 'dist/tests/a.js', 'dist/index.js.map', 'src/index.ts', 'dist/a.test.js']);
  assert.ok(problems.some((p) => p.includes('missing from tarball: README.md')));
  assert.ok(problems.some((p) => p.includes('missing from tarball: LICENSE')));
  assert.ok(problems.some((p) => p.includes('missing from tarball: dist/index.js')));
  assert.ok(problems.some((p) => p.includes('test output') && p.includes('dist/tests/a.js')));
  assert.ok(problems.some((p) => p.includes('source map')));
  assert.ok(problems.some((p) => p.includes('unexpected file') && p.includes('src/index.ts')));
  assert.ok(problems.some((p) => p.includes('dist/a.test.js')));
});

const pkg = { name: '@scope/pkg', version: '1.2.3', mcpName: 'io.github.owner/repo' };
const manifest = {
  name: 'io.github.owner/repo',
  version: '1.2.3',
  packages: [{ identifier: '@scope/pkg', version: '1.2.3' }]
};

test('versions: agreeing files pass', () => {
  assert.deepEqual(checkVersionAgreement(pkg, manifest), []);
});

test('versions: reports each disagreement', () => {
  const bad = {
    name: 'io.github.other/repo',
    version: '9.9.9',
    packages: [{ identifier: '@scope/other', version: '8.8.8' }]
  };
  const problems = checkVersionAgreement(pkg, bad);
  assert.equal(problems.length, 4);
});

test('versions: missing mcpName, missing packages and placeholder namespace', () => {
  assert.ok(checkVersionAgreement({ ...pkg, mcpName: undefined }, manifest).some((p) => p.includes('no mcpName')));
  assert.deepEqual(checkVersionAgreement(pkg, { name: 'x' }), ['server.json has no packages entry']);
  const placeholder = 'io.github.<owner>/repo';
  const problems = checkVersionAgreement({ ...pkg, mcpName: placeholder }, { ...manifest, name: placeholder });
  assert.ok(problems.some((p) => p.includes('placeholder')));
});

test('scan: detects identifier-, phone- and credential-like strings without returning values', () => {
  const nine = '7'.repeat(9);
  const phone = ['+', '1', ' ', '555', ' ', '010', ' ', '2030'].join('');
  const token = 'ghp_' + 'a'.repeat(36);
  const text = [`id: ${nine}`, `call ${phone}`, `token ${token}`, 'plain text'].join('\n');
  const findings = scanText(text);
  assert.deepEqual(
    findings.map((f) => `${f.line}:${f.kind}`).sort(),
    ['1:identifier', '2:phone', '3:credential'].sort()
  );
  assert.ok(!JSON.stringify(findings).includes(nine));
});

test('scan: detects quoted secret assignments and private key headers', () => {
  const assignment = ['pass', 'word', ' = "', 'x'.repeat(20), '"'].join('');
  const header = ['-----BEGIN ', 'RSA PRIVATE', ' KEY-----'].join('');
  assert.equal(scanText(assignment)[0]?.kind, 'credential');
  assert.equal(scanText(header)[0]?.kind, 'credential');
});

test('scan: ignores references, short numbers, long numbers, hex and versions', () => {
  const text = [
    'NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}',
    'password = process.env.PASSWORD',
    'count 12345678',
    'timestamp ' + '1'.repeat(13),
    'hash ' + 'ab' + '1'.repeat(9) + 'cd',
    'version 1.0.0'
  ].join('\n');
  assert.deepEqual(scanText(text), []);
});

test('scan: allowed canary literal is skipped only when passed in', () => {
  const canary = '4'.repeat(9);
  assert.equal(scanText(`x ${canary}`).length, 1);
  assert.deepEqual(scanText(`x ${canary}`, { allowedLiterals: [canary] }), []);
});

test('canary extraction reads the constant from module source', () => {
  const canary = '0'.repeat(8) + '1';
  assert.deepEqual(extractCanaryLiterals(`export const CANARY = '${canary}';`), [canary]);
  assert.deepEqual(extractCanaryLiterals('nothing here'), []);
});

test('sensitive check: canary allowed only in canary module and golden corpus', () => {
  const canary = '4'.repeat(9);
  const files = {
    'packages/mcp-fhir-server/src/tests/fixtures/canary.ts': `x ${canary}`,
    'packages/mcp-fhir-server/src/tests/golden/a/input.json': `{"v":"${canary}"}`,
    'docs/other.md': `see ${canary}`,
    'package-lock.json': `${'7'.repeat(9)}`,
    'logo.png': `${'7'.repeat(9)}`
  };
  const problems = checkSensitiveStrings(Object.keys(files), (p) => files[p], [canary]);
  assert.deepEqual(problems, ['docs/other.md:1 identifier-like string']);
});

test('claude local settings: tracked or unignored files fail, untracked and ignored passes', () => {
  const file = '.claude/settings.local.json';
  assert.equal(checkClaudeLocalUntracked([file], `${file}\n`).length, 1);
  assert.equal(checkClaudeLocalUntracked([], 'node_modules\n').length, 1);
  assert.equal(checkClaudeLocalUntracked([file], '').length, 2);
  assert.deepEqual(checkClaudeLocalUntracked(['README.md'], `# local\n${file}\n`), []);
});

test('allow rules: leading-zero identifiers, zero-run and fictional phones, marked credential literals', () => {
  const lz = '0'.repeat(7) + '26';
  const zeroPhone = ['+', '972', '-', '50', '-', '0000018'].join('');
  const nanp = ['212', '-', '555', '-', '0123'].join('');
  const marked = ['pass', 'word', ': "', 'test-', 'x'.repeat(20), '"'].join('');
  assert.deepEqual(scanText([`id ${lz}`, `tel ${zeroPhone}`, `tel ${nanp}`, marked].join('\n')), []);
});

test('allow rules stay narrow: real-looking values and unmarked secrets still fail', () => {
  const nanpReal = ['212', '-', '555', '-', '4567'].join('');
  const unmarked = ['pass', 'word', ': "', 'q'.repeat(20), '"'].join('');
  const token = 'ghp_' + 'a'.repeat(36) + ' test';
  const kinds = scanText([`id ${'7'.repeat(9)}`, `tel ${nanpReal}`, unmarked, token].join('\n')).map((f) => f.kind);
  assert.deepEqual(kinds.sort(), ['credential', 'credential', 'identifier', 'phone']);
});
