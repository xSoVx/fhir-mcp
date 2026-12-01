#!/usr/bin/env node
// Copies the Server package.json version into both server.json version fields.
// Usage:
//   node scripts/sync-manifest-version.mjs          write server.json
//   node scripts/sync-manifest-version.mjs --check  exit 1 on mismatch, no write
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const pkgPath = resolve(root, 'packages/mcp-fhir-server/package.json');
const manifestPath = resolve(root, 'server.json');
const checkOnly = process.argv.includes('--check');

const fail = (message) => {
  console.error(`sync-manifest-version: ${message}`);
  process.exit(1);
};

const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
const version = pkg.version;

if (typeof version !== 'string' || version.length === 0) {
  fail(`no version in ${pkgPath}`);
}
if (!Array.isArray(manifest.packages) || manifest.packages.length === 0) {
  fail('server.json has no packages entry');
}

const mismatches = [];
if (manifest.version !== version) {
  mismatches.push(`version: ${manifest.version} != ${version}`);
}
if (manifest.packages[0].version !== version) {
  mismatches.push(`packages[0].version: ${manifest.packages[0].version} != ${version}`);
}

if (checkOnly) {
  if (mismatches.length > 0) {
    fail(`mismatch with package.json (${mismatches.join('; ')})`);
  }
  console.log(`server.json versions match package.json (${version})`);
  process.exit(0);
}

manifest.version = version;
manifest.packages[0].version = version;
writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`server.json updated to ${version}`);
