import net from 'net';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Minimum length of a bridge credential. Short secrets are rejected at startup. */
export const MIN_TOKEN_LENGTH = 24;

const TRUST_PROXY_KEYWORDS = new Set(['loopback', 'linklocal', 'uniquelocal']);

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

export interface BridgeConfig {
  /** Accepted bearer / API-key credentials. Never empty. */
  authTokens: string[];
  host: string;
  port: number;
  /** Exact origins allowed by CORS. Empty means no cross-origin access. */
  allowedOrigins: string[];
  /** Named proxies for Express `trust proxy`; `false` when none is configured. */
  trustProxy: string[] | false;
  /** True for every NODE_ENV except an explicit `development`. */
  isProduction: boolean;
  /** When true, plain-HTTP requests (other than /health) are refused. */
  requireHttps: boolean;
  /** Absolute path of the stdio MCP server entry point. */
  serverPath: string;
}

function parseTokens(env: NodeJS.ProcessEnv): string[] {
  const raw = env.BRIDGE_AUTH_TOKEN ?? '';
  const tokens = raw
    .split(',')
    .map(token => token.trim())
    .filter(token => token.length > 0);

  if (tokens.length === 0) {
    throw new ConfigError(
      'BRIDGE_AUTH_TOKEN is not set. The bridge requires a bearer token or API key on every route except /health.'
    );
  }
  if (tokens.some(token => token.length < MIN_TOKEN_LENGTH)) {
    throw new ConfigError(`Every BRIDGE_AUTH_TOKEN value must be at least ${MIN_TOKEN_LENGTH} characters.`);
  }
  return tokens;
}

function parseOrigins(raw: string | undefined): string[] {
  if (!raw || raw.trim() === '') return [];
  const origins: string[] = [];
  for (const entry of raw.split(',').map(value => value.trim()).filter(Boolean)) {
    if (entry === '*') {
      throw new ConfigError('ALLOWED_ORIGINS must list explicit origins; a wildcard is not allowed.');
    }
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      throw new ConfigError('ALLOWED_ORIGINS contains an entry that is not a valid origin.');
    }
    if (parsed.origin === 'null' || parsed.origin !== entry) {
      throw new ConfigError('ALLOWED_ORIGINS entries must be bare origins such as https://app.example.org.');
    }
    origins.push(parsed.origin);
  }
  return origins;
}

function isCidr(entry: string): boolean {
  const [address, prefix, ...rest] = entry.split('/');
  if (rest.length > 0 || prefix === undefined || !/^\d{1,3}$/.test(prefix)) return false;
  const family = net.isIP(address);
  if (family === 0) return false;
  return Number(prefix) <= (family === 4 ? 32 : 128);
}

/**
 * `trust proxy` is only enabled for proxies named explicitly: IP addresses,
 * CIDR ranges, or the Express keywords loopback / linklocal / uniquelocal.
 * `true`, hop counts and wildcards are rejected because they let any client
 * forge X-Forwarded-* headers.
 */
function parseTrustProxy(raw: string | undefined): string[] | false {
  if (!raw || raw.trim() === '') return false;
  const entries = raw.split(',').map(value => value.trim()).filter(Boolean);
  for (const entry of entries) {
    if (!(TRUST_PROXY_KEYWORDS.has(entry) || net.isIP(entry) !== 0 || isCidr(entry))) {
      throw new ConfigError(
        'TRUST_PROXY must name the proxy (IP address, CIDR range, loopback, linklocal or uniquelocal).'
      );
    }
  }
  return entries.length > 0 ? entries : false;
}

function parsePort(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === '') return 3001;
  if (!/^\d{1,5}$/.test(raw.trim())) throw new ConfigError('PORT must be an integer between 0 and 65535.');
  const port = Number(raw.trim());
  if (port > 65535) throw new ConfigError('PORT must be an integer between 0 and 65535.');
  return port;
}

/**
 * Build the bridge configuration from the environment.
 * Throws ConfigError on any unsafe or missing setting so the process can exit at startup.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): BridgeConfig {
  // Anything other than an explicit `development` is production (including unset).
  const isProduction = env.NODE_ENV !== 'development';

  // REQUIRE_HTTPS=true always enforces; =false disables; unset enforces in production.
  const requireHttps =
    env.REQUIRE_HTTPS === 'true' ? true : env.REQUIRE_HTTPS === 'false' ? false : isProduction;

  return {
    authTokens: parseTokens(env),
    host: env.BIND_HOST?.trim() || '127.0.0.1',
    port: parsePort(env.PORT),
    allowedOrigins: parseOrigins(env.ALLOWED_ORIGINS),
    trustProxy: parseTrustProxy(env.TRUST_PROXY),
    isProduction,
    requireHttps,
    serverPath: env.MCP_SERVER_PATH?.trim() || path.resolve(__dirname, '../../../mcp-fhir-server/dist/index.js')
  };
}
