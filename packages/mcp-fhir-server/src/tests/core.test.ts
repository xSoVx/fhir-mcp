import { describe, test, expect, jest } from '@jest/globals';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createCore } from '../core.js';
import { StaticIdentityProvider, RequestScopedIdentityProvider } from '../security/identity.js';

/**
 * Task 16.2 (design finding F1, invariant S5): one composition root.
 * Both entry points call `createCore`, publish the same tools from it, and no
 * server setting is read from `process.env` outside the allowed readers.
 */
const SRC = join(dirname(fileURLToPath(import.meta.url)), '..');

const ENV = {
  FHIR_ALLOW_PUBLIC_DEMO: 'true',
  ENABLE_AUDIT: 'false'
} as NodeJS.ProcessEnv;

const EXPECTED_TOOLS = [
  'fhir.capabilities',
  'fhir.search',
  'fhir.read',
  'fhir.create',
  'fhir.update',
  'terminology.expand',
  'terminology.lookup',
  'terminology.translate'
];

function stripComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function source(rel: string): string {
  return stripComments(readFileSync(join(SRC, rel), 'utf8'));
}

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...sourceFiles(full));
    else if (/\.ts$/.test(name) && !name.endsWith('.d.ts')) out.push(full);
  }
  return out;
}

describe('createCore: one composition root', () => {
  test('stdio and HTTP bindings publish the same tool names, in order', () => {
    const stdio = createCore({ identity: 'static-service-principal', env: ENV });
    const http = createCore({ identity: 'request-scoped', env: ENV });
    expect(stdio.toolNames()).toEqual(EXPECTED_TOOLS);
    expect(http.toolNames()).toEqual(stdio.toolNames());
    expect(http.listTools().map((t) => t.name)).toEqual(stdio.listTools().map((t) => t.name));
  });

  test('identity binding is the only difference', () => {
    const stdio = createCore({ identity: 'static-service-principal', env: ENV });
    const http = createCore({ identity: 'request-scoped', env: ENV });
    expect(stdio.identityProvider).toBeInstanceOf(StaticIdentityProvider);
    expect(stdio.servicePrincipal).toBeUndefined();
    expect(http.identityProvider).toBeInstanceOf(RequestScopedIdentityProvider);
  });

  test('transport mode is read by the core; only exactly "http" selects HTTP', () => {
    expect(createCore({ identity: 'request-scoped', env: ENV }).transport).toBe('stdio');
    expect(createCore({ identity: 'request-scoped', env: { ...ENV, MCP_TRANSPORT: 'http' } }).transport).toBe('http');
    expect(createCore({ identity: 'request-scoped', env: { ...ENV, MCP_TRANSPORT: 'HTTP' } }).transport).toBe('stdio');
  });

  test('unknown tool throws the fixed message, never echoes the name, and is audited by error class', async () => {
    const core = createCore({ identity: 'request-scoped', env: ENV });
    const log = jest.spyOn(core.auditLogger, 'log').mockImplementation((() => Promise.resolve()) as never);
    const hostile = 'evil<script>-name';
    const connection = { connectionId: 'conn-test-1' };
    await expect(core.callTool(hostile, {}, connection)).rejects.toThrow(/^Unknown tool$/);
    expect(log).toHaveBeenCalledTimes(1);
    const record = log.mock.calls[0][0] as unknown as Record<string, unknown>;
    expect(record.success).toBe(false);
    expect(record.sessionId).toBe('conn-test-1');
    expect(typeof record.error).toBe('string');
    expect(String(record.error)).not.toContain('Unknown tool');
  });

  test('a prototype-chain name is not a tool', async () => {
    const core = createCore({ identity: 'request-scoped', env: ENV });
    jest.spyOn(core.auditLogger, 'log').mockImplementation((() => Promise.resolve()) as never);
    await expect(core.callTool('constructor', {}, { connectionId: 'c' })).rejects.toThrow(/^Unknown tool$/);
  });

  test('each stdio connection id is fresh', () => {
    const core = createCore({ identity: 'request-scoped', env: ENV });
    const a = core.createStdioConnection();
    const b = core.createStdioConnection();
    expect(a.connectionId).toMatch(/^stdio-/);
    expect(a.connectionId).not.toBe(b.connectionId);
  });
});

describe('entry points contain no duplicate wiring (structural)', () => {
  const entries = ['index.ts', 'http.ts'];

  test.each(entries)('%s composes through createCore', (file) => {
    expect(source(file)).toMatch(/\bcreateCore\(\s*\{/);
  });

  test.each(entries)('%s has no constructor wiring, tool lists, dispatch or phi_strict override', (file) => {
    const text = source(file);
    for (const forbidden of [
      /\bnew (PipelineRunner|FhirProvider|TerminologyProvider|PhiGuard|SecurityMiddleware|AuditLogger)\b/,
      /\bsetupHandlers\b/,
      /\bphiStrictRateLimit\b/,
      /\bphi_strict\b/,
      /ListToolsRequestSchema|CallToolRequestSchema/,
      /Unknown tool/,
      /\bvalidateStartup\b/,
      /\bget\w+Tool\(\)/
    ]) {
      expect(text).not.toMatch(forbidden);
    }
  });

  test('the entry points read no environment variables directly', () => {
    for (const file of entries) {
      expect(source(file)).not.toMatch(/process\.env/);
    }
  });

  test('only the core builds the pipeline runner and the Server', () => {
    const builders = sourceFiles(SRC)
      .map((f) => ({ rel: relative(SRC, f).split(sep).join('/'), text: stripComments(readFileSync(f, 'utf8')) }))
      .filter(({ rel }) => !rel.startsWith('tests/'))
      .filter(({ text }) => /\bnew (PipelineRunner|Server)\(/.test(text))
      .map(({ rel }) => rel);
    expect(builders).toEqual(['core.ts']);
  });
});

describe('S5: server settings are read from the environment only by the allowed readers', () => {
  /** Files that may mention process.env in production code, with the reason. */
  const ALLOWED: Readonly<Record<string, string>> = {
    'core.ts': 'composition root: default environment',
    'startup-config.ts': 'startup validation: default environment',
    'security/identity.ts': 'service identity parsers: default environment parameter',
    'security/audit/key-chain.ts': 'audit key material (AUDIT_HASH_KEY, AUDIT_CHAIN_KEY), owned by the logger',
    'security/audit/sink.ts': 'audit sink selection (AUDIT_SINK), owned by the logger',
    'security-headers.ts': 'NODE_ENV transport-security hint (transport layer, next to http-listener.ts)'
  };

  test('no other production file reads process.env', () => {
    const offenders = sourceFiles(SRC)
      .map((f) => ({ rel: relative(SRC, f).split(sep).join('/'), text: stripComments(readFileSync(f, 'utf8')) }))
      .filter(({ rel }) => !rel.startsWith('tests/'))
      .filter(({ text }) => /process\.env/.test(text))
      .map(({ rel }) => rel)
      .filter((rel) => !Object.prototype.hasOwnProperty.call(ALLOWED, rel));
    expect(offenders).toEqual([]);
  });
});
