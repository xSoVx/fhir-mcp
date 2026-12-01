import { readFileSync } from 'node:fs';

/**
 * Single source of truth for the server version: the package's own
 * package.json. Both src/ and dist/ sit directly inside the package, so
 * `../package.json` resolves identically from src/version.ts and
 * dist/version.js (package.json ships in the npm tarball).
 */
function readPackageVersion(): string {
  const raw = readFileSync(new URL('../package.json', import.meta.url), 'utf8');
  const parsed = JSON.parse(raw) as { version?: unknown };
  if (typeof parsed.version !== 'string' || parsed.version.length === 0) {
    throw new Error('package.json has no valid "version" field');
  }
  return parsed.version;
}

export const SERVER_VERSION: string = readPackageVersion();
