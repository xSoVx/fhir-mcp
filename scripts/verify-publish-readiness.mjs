#!/usr/bin/env node
// Pre-publish readiness check for @fhir-mcp/server (Requirement 13, Task 13.1).
//
// Usage:
//   node scripts/verify-publish-readiness.mjs               run every check
//   node scripts/verify-publish-readiness.mjs --skip-pack   skip the npm pack check
//
// Exit code 0 when every check passes, 1 otherwise.
//
// The script never prints a matched value. Sensitive-string findings are
// reported as file, line and kind only.
//
// Checks that need a human (npm ownership, registry namespace, history
// cleanup, branch protection) live in
// .kiro/specs/mcp-registry-publish-remediation/maintainer-checklist.md.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PKG_PATH = 'packages/mcp-fhir-server/package.json';
const MANIFEST_PATH = 'server.json';
const CLAUDE_LOCAL = '.claude/settings.local.json';
const CANARY_FILE = 'packages/mcp-fhir-server/src/tests/fixtures/canary.ts';
const GOLDEN_DIR = 'packages/mcp-fhir-server/src/tests/golden/';

// ---------------------------------------------------------------------------
// Check 1: pack contents
// ---------------------------------------------------------------------------

/**
 * @param {string[]} paths file paths as listed by `npm pack --dry-run --json`
 * @returns {string[]} problems, empty when the tarball is clean
 */
export function checkPackContents(paths) {
  const problems = [];
  const fixed = new Set(['package.json', 'README.md', 'LICENSE']);
  for (const required of [...fixed, 'dist/index.js']) {
    if (!paths.includes(required)) problems.push(`missing from tarball: ${required}`);
  }
  for (const p of paths) {
    if (fixed.has(p)) continue;
    if (!p.startsWith('dist/')) {
      problems.push(`unexpected file in tarball: ${p}`);
    } else if (p.startsWith('dist/tests/') || /\.test\.[cm]?js$/.test(p)) {
      problems.push(`test output in tarball: ${p}`);
    } else if (p.endsWith('.map')) {
      problems.push(`source map in tarball: ${p}`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Check 2: version and name agreement
// ---------------------------------------------------------------------------

/**
 * @param {{name?: string, version?: string, mcpName?: string}} pkg
 * @param {{name?: string, version?: string, packages?: Array<{identifier?: string, version?: string}>}} manifest
 * @returns {string[]}
 */
export function checkVersionAgreement(pkg, manifest) {
  const problems = [];
  const entry = Array.isArray(manifest.packages) ? manifest.packages[0] : undefined;
  if (!pkg.version) problems.push('package.json has no version');
  if (!entry) {
    problems.push('server.json has no packages entry');
    return problems;
  }
  if (manifest.version !== pkg.version) {
    problems.push('server.json version differs from package.json version');
  }
  if (entry.version !== pkg.version) {
    problems.push('server.json packages[0].version differs from package.json version');
  }
  if (entry.identifier !== pkg.name) {
    problems.push('server.json packages[0].identifier differs from package.json name');
  }
  if (!pkg.mcpName) {
    problems.push('package.json has no mcpName');
  } else if (pkg.mcpName !== manifest.name) {
    problems.push('package.json mcpName differs from server.json name');
  }
  for (const [label, value] of [
    ['mcpName', pkg.mcpName],
    ['server.json name', manifest.name]
  ]) {
    if (typeof value === 'string' && /[<>]/.test(value)) {
      problems.push(`${label} still contains a placeholder`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Check 3: sensitive-looking strings
// ---------------------------------------------------------------------------

// Patterns are built so that this file contains none of the strings it detects.
const NINE_DIGITS = /\b\d{9}\b/g;
const PHONE_PATTERNS = [
  /(?<![\w.])\+\d{1,3}[ -]?\d{1,4}[ -]?\d{3,4}[ -]?\d{3,4}(?![\w])/g,
  /(?<![\w.])\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w])/g,
  /(?<![\w.])0[2-9]\d?-\d{7}(?![\w])/g
];
const CREDENTIAL_PATTERNS = [
  /\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{30,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{30,}/g,
  /\bnpm_[A-Za-z0-9]{30,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\bsk-[A-Za-z0-9]{20,}/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  // key = "long literal" assignments; ${{ ... }} and $VAR references do not match.
  /\b(?:password|passwd|secret|api[_-]?key|auth[_-]?token|access[_-]?token)\b['"]?\s*[:=]\s*['"][A-Za-z0-9+/_.=-]{16,}['"]/gi
];

// ---------------------------------------------------------------------------
// Documented allow rules. Each is deliberately narrow; there is no per-file or
// blanket exemption beyond the canary file and the golden corpus below.
//
//  1. Identifier: a nine-digit value with a LEADING ZERO is a synthetic
//     placeholder. Real-looking test identifiers must not be added; use the
//     canary (fixtures/canary.ts) or another leading-zero value.
//  2. Identifier: the canary literal itself, in the canary module and in the
//     golden corpus (which stores it as fixture data).
//  3. Phone: a number containing a run of four or more zeros (synthetic, e.g.
//     the canary-derived number) or a North American fictional number
//     (exchange 555, line 0100-0199).
//  4. Credential: a key = "literal" assignment whose literal contains an
//     explicit placeholder marker (test, dummy, example, placeholder, fake).
// ---------------------------------------------------------------------------

const LEADING_ZERO_ID = /^0\d{8}$/;
const FICTIONAL_NANP = /\d{3}-?555-?01\d{2}(?!\d)/;
const PLACEHOLDER_MARKER = /test|dummy|example|placeholder|fake/i;
const KEY_VALUE_CREDENTIAL = CREDENTIAL_PATTERNS[CREDENTIAL_PATTERNS.length - 1];

/** @param {string} matched */
function isSyntheticPhone(matched) {
  return /0{4,}/.test(matched.replace(/\D/g, '')) || FICTIONAL_NANP.test(matched.replace(/[ .()]/g, ''));
}

/**
 * Scan text and report where sensitive-looking strings appear. Matched values
 * are never returned.
 *
 * @param {string} text
 * @param {{allowedLiterals?: string[]}} [options] literals (synthetic canary)
 *   that are permitted in this file
 * @returns {Array<{line: number, kind: 'identifier'|'phone'|'credential'}>}
 */
export function scanText(text, options = {}) {
  const allowed = new Set(options.allowedLiterals ?? []);
  const findings = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((content, index) => {
    const line = index + 1;
    for (const m of content.matchAll(NINE_DIGITS)) {
      if (!allowed.has(m[0]) && !LEADING_ZERO_ID.test(m[0])) findings.push({ line, kind: 'identifier' });
    }
    const phoneHit = PHONE_PATTERNS.some((re) =>
      [...content.matchAll(re)].some((m) => !isSyntheticPhone(m[0]))
    );
    if (phoneHit) findings.push({ line, kind: 'phone' });
    const credentialHit = CREDENTIAL_PATTERNS.some((re) =>
      [...content.matchAll(re)].some((m) => !(re === KEY_VALUE_CREDENTIAL && PLACEHOLDER_MARKER.test(m[0])))
    );
    if (credentialHit) findings.push({ line, kind: 'credential' });
  });
  return findings;
}

const SCANNED_EXTENSIONS = /\.(ts|js|mjs|cjs|json|md|yml|yaml|toml|sh|http|txt|env|example)$/i;
const SKIPPED_FILES = new Set(['package-lock.json']);

/**
 * @param {string[]} trackedFiles
 * @param {(path: string) => string} read
 * @param {string[]} canaryLiterals the synthetic canary, read from the canary module
 * @returns {string[]} one problem per finding, as "path:line kind"
 */
export function checkSensitiveStrings(trackedFiles, read, canaryLiterals = []) {
  const problems = [];
  for (const file of trackedFiles) {
    const base = file.split('/').pop();
    if (SKIPPED_FILES.has(base) || !SCANNED_EXTENSIONS.test(file)) continue;
    const canaryAllowed = file === CANARY_FILE || file.startsWith(GOLDEN_DIR);
    let text;
    try {
      text = read(file);
    } catch {
      continue;
    }
    for (const f of scanText(text, { allowedLiterals: canaryAllowed ? canaryLiterals : [] })) {
      problems.push(`${file}:${f.line} ${f.kind}-like string`);
    }
  }
  return problems;
}

/** Extract the synthetic canary literal(s) from the canary module source. */
export function extractCanaryLiterals(source) {
  const m = source.match(/export const CANARY\s*=\s*'(\d+)'/);
  return m ? [m[1]] : [];
}

// ---------------------------------------------------------------------------
// Check 4: private local settings file
// ---------------------------------------------------------------------------

/**
 * @param {string[]} trackedFiles
 * @param {string} gitignoreText
 * @returns {string[]}
 */
export function checkClaudeLocalUntracked(trackedFiles, gitignoreText) {
  const problems = [];
  if (trackedFiles.includes(CLAUDE_LOCAL)) {
    problems.push(`${CLAUDE_LOCAL} is tracked. MAINTAINER ACTION (Requirement 13.4): run "git rm --cached ${CLAUDE_LOCAL}" and commit; this script never runs it`);
  }
  const ignored = gitignoreText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .some((l) => l === CLAUDE_LOCAL || l === `/${CLAUDE_LOCAL}` || l === '.claude/settings.local.json' || l === '*.local.json');
  if (!ignored) problems.push(`${CLAUDE_LOCAL} is not listed in .gitignore`);
  return problems;
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

function run(command, args) {
  const result = spawnSync(command, args, {
    cwd: ROOT,
    encoding: 'utf8',
    shell: process.platform === 'win32',
    maxBuffer: 64 * 1024 * 1024
  });
  return result;
}

function readPackPaths() {
  const result = run('npm', ['pack', '--dry-run', '--json', '--ignore-scripts', '-w', '@fhir-mcp/server']);
  if (result.status !== 0) {
    throw new Error(`npm pack failed (exit ${result.status}); has the package been built?`);
  }
  const parsed = JSON.parse(result.stdout);
  const files = parsed[0]?.files;
  if (!Array.isArray(files)) throw new Error('npm pack output has no file list');
  return files.map((f) => String(f.path).replace(/\\/g, '/'));
}

function listTrackedFiles() {
  const result = run('git', ['ls-files']);
  if (result.status !== 0) throw new Error('git ls-files failed');
  return result.stdout.split(/\r?\n/).filter(Boolean);
}

const readRepoFile = (p) => readFileSync(resolve(ROOT, p), 'utf8');

/**
 * @param {{skipPack?: boolean}} options
 * @returns {Array<{name: string, problems: string[]}>}
 */
export function runAllChecks(options = {}) {
  const results = [];
  const guard = (name, fn) => {
    try {
      results.push({ name, problems: fn() });
    } catch (error) {
      results.push({ name, problems: [`check could not run: ${error instanceof Error ? error.message : 'unknown error'}`] });
    }
  };

  if (!options.skipPack) guard('pack contents', () => checkPackContents(readPackPaths()));
  guard('version and name agreement', () =>
    checkVersionAgreement(JSON.parse(readRepoFile(PKG_PATH)), JSON.parse(readRepoFile(MANIFEST_PATH)))
  );
  guard('no identifier, phone or credential-like strings', () => {
    const canary = existsSync(resolve(ROOT, CANARY_FILE)) ? extractCanaryLiterals(readRepoFile(CANARY_FILE)) : [];
    return checkSensitiveStrings(listTrackedFiles(), readRepoFile, canary);
  });
  guard('.claude/settings.local.json untracked', () =>
    checkClaudeLocalUntracked(listTrackedFiles(), existsSync(resolve(ROOT, '.gitignore')) ? readRepoFile('.gitignore') : '')
  );
  return results;
}

function main() {
  const results = runAllChecks({ skipPack: process.argv.includes('--skip-pack') });
  let failed = false;
  for (const { name, problems } of results) {
    if (problems.length === 0) {
      console.log(`PASS  ${name}`);
    } else {
      failed = true;
      console.log(`FAIL  ${name}`);
      for (const p of problems) console.log(`      - ${p}`);
    }
  }
  console.log(
    failed
      ? '\nNot ready to publish. Also complete the maintainer checklist before tagging.'
      : '\nAutomated checks passed. Complete the maintainer checklist before tagging.'
  );
  process.exit(failed ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}
