/**
 * Testable pieces of the HTTP transport (task 7.2).
 *
 * `http.ts` has process-level side effects at import time (it constructs the
 * server and starts listening), so everything that can be tested without a
 * running server lives here: config parsing, the Host/Origin allow-list
 * predicates, response-header construction and the request-handler factory.
 *
 * Nothing in this module logs a request value, a header value, a body or a
 * token. Error handling reports an error CLASS name only.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { JSONRPCMessageSchema } from '@modelcontextprotocol/sdk/types.js';
import { SecurityHeadersManager } from './security-headers.js';
import type { ServicePrincipal } from './security/identity.js';
import {
  DEFAULT_MAX_SESSIONS_PER_PRINCIPAL,
  DEFAULT_MAX_SESSIONS_TOTAL,
  DEFAULT_SESSION_IDLE_TIMEOUT_MS,
  SessionLimitError
} from './session-registry.js';

/** Documented minimum length of `AUTH_TOKEN` (characters). */
export const MIN_AUTH_TOKEN_LENGTH = 32;
/** Default bind address; override with `HOST`. */
export const DEFAULT_HTTP_HOST = '127.0.0.1';
export const DEFAULT_HTTP_PORT = 8080;
/** Largest accepted POST body. */
export const MAX_REQUEST_BODY_BYTES = 1024 * 1024;

export const ALLOW_UNAUTHENTICATED_HTTP_ENV = 'ALLOW_UNAUTHENTICATED_HTTP';

export interface HttpTransportConfig {
  /** Required unless `allowUnauthenticatedHttp`. The first configured token. */
  authToken?: string;
  /**
   * Every configured token (`AUTH_TOKEN` may hold several, comma separated).
   * Each maps to its own Principal. Empty only for the open bridge.
   */
  authTokens: readonly string[];
  /** Cap on concurrent SSE sessions (`MAX_SESSIONS_TOTAL`). */
  maxSessionsTotal: number;
  /** Cap per Principal, or per token when no Principal is bound (`MAX_SESSIONS_PER_PRINCIPAL`). */
  maxSessionsPerPrincipal: number;
  /** Sessions with no POST for this long are closed (`SESSION_IDLE_TIMEOUT_MS`). */
  sessionIdleTimeoutMs: number;
  allowUnauthenticatedHttp: boolean;
  minAuthTokenLength: number;
  /** Bind address, without IPv6 brackets. */
  host: string;
  port: number;
  /** Host header allow-list (lower-case). Entry without a port matches any port. */
  allowedHosts: readonly string[];
  /** Origin header allow-list (normalised, lower-case origins). Empty by default. */
  allowedOrigins: readonly string[];
}

export type HttpConfigResult =
  | { ok: true; config: HttpTransportConfig; warnings: string[] }
  | { ok: false; errors: string[] };

const HOST_HEADER_PATTERN = /^(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::(\d{1,5}))?$/;
const BIND_HOST_PATTERN = /^[A-Za-z0-9._:[\]-]+$/;
const WILDCARD_BINDS = new Set(['0.0.0.0', '::']);

function splitList(value: string | undefined): string[] {
  return (value ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  name: string,
  errors: string[]
): number {
  const value = (raw ?? '').trim();
  if (value.length === 0) {
    return fallback;
  }
  if (!/^\d{1,9}$/.test(value) || Number(value) < 1) {
    errors.push(`${name} must be a positive integer.`);
    return fallback;
  }
  return Number(value);
}

function bracket(host: string): string {
  return host.includes(':') ? `[${host}]` : host;
}

/** True for loopback bind addresses. */
export function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === 'localhost' || h === '::1' || h === '127.0.0.1' || /^127\.\d+\.\d+\.\d+$/.test(h);
}

/**
 * Parse and validate the HTTP transport environment. Pure: no exit, no I/O.
 * Messages name variables, never values.
 */
export function parseHttpTransportConfig(
  env: Readonly<Record<string, string | undefined>>
): HttpConfigResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  const rawToken = env.AUTH_TOKEN ?? '';
  const allowUnauthenticatedHttp = env[ALLOW_UNAUTHENTICATED_HTTP_ENV] === 'true';
  const minAuthTokenLength = MIN_AUTH_TOKEN_LENGTH;

  // `AUTH_TOKEN` may hold several comma-separated tokens, one per caller.
  const tokens = rawToken.length === 0 ? [] : rawToken.split(',').map((s) => s.trim());
  const token = tokens[0] ?? '';

  if (rawToken.length === 0) {
    if (!allowUnauthenticatedHttp) {
      errors.push(
        `AUTH_TOKEN is not set. Set AUTH_TOKEN (at least ${minAuthTokenLength} characters) ` +
          `or set ${ALLOW_UNAUTHENTICATED_HTTP_ENV}=true to run an open bridge.`
      );
    }
  } else if (tokens.some((t) => t.length < minAuthTokenLength)) {
    // A configured-but-weak (or empty) token is never accepted, even with the open-bridge flag.
    errors.push(`AUTH_TOKEN is shorter than the ${minAuthTokenLength}-character minimum.`);
  } else if (new Set(tokens).size !== tokens.length) {
    errors.push('AUTH_TOKEN lists the same token more than once; each token must be distinct.');
  }

  const maxSessionsTotal = parsePositiveInt(
    env.MAX_SESSIONS_TOTAL,
    DEFAULT_MAX_SESSIONS_TOTAL,
    'MAX_SESSIONS_TOTAL',
    errors
  );
  const maxSessionsPerPrincipal = parsePositiveInt(
    env.MAX_SESSIONS_PER_PRINCIPAL,
    DEFAULT_MAX_SESSIONS_PER_PRINCIPAL,
    'MAX_SESSIONS_PER_PRINCIPAL',
    errors
  );
  const sessionIdleTimeoutMs = parsePositiveInt(
    env.SESSION_IDLE_TIMEOUT_MS,
    DEFAULT_SESSION_IDLE_TIMEOUT_MS,
    'SESSION_IDLE_TIMEOUT_MS',
    errors
  );

  const rawHost = (env.HOST ?? '').trim();
  let host = DEFAULT_HTTP_HOST;
  if (rawHost.length > 0) {
    const unbracketed = rawHost.replace(/^\[(.*)\]$/, '$1');
    if (!BIND_HOST_PATTERN.test(unbracketed)) {
      errors.push('HOST is not a valid bind address.');
    } else {
      host = unbracketed;
    }
  }

  const rawPort = (env.PORT ?? '').trim();
  let port = DEFAULT_HTTP_PORT;
  if (rawPort.length > 0) {
    if (!/^\d{1,5}$/.test(rawPort) || Number(rawPort) > 65535) {
      errors.push('PORT must be an integer between 0 and 65535.');
    } else {
      port = Number(rawPort);
    }
  }

  const allowedHosts = new Set<string>(['localhost', '127.0.0.1', '[::1]']);
  if (!WILDCARD_BINDS.has(host)) {
    allowedHosts.add(bracket(host.toLowerCase()));
  }
  for (const entry of splitList(env.ALLOWED_HOSTS)) {
    const e = entry.toLowerCase();
    if (!HOST_HEADER_PATTERN.test(e)) {
      errors.push('ALLOWED_HOSTS contains an invalid entry (wildcards are not supported).');
      break;
    }
    allowedHosts.add(e);
  }

  const allowedOrigins = new Set<string>();
  for (const entry of splitList(env.ALLOWED_ORIGINS)) {
    let origin: string | undefined;
    try {
      const u = new URL(entry);
      if ((u.protocol === 'http:' || u.protocol === 'https:') && u.origin !== 'null') {
        origin = u.origin.toLowerCase();
      }
    } catch {
      origin = undefined;
    }
    if (origin === undefined) {
      errors.push('ALLOWED_ORIGINS contains an invalid entry (use full http(s) origins, no wildcards).');
      break;
    }
    allowedOrigins.add(origin);
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  if (token.length === 0 && allowUnauthenticatedHttp) {
    warnings.push(
      `${ALLOW_UNAUTHENTICATED_HTTP_ENV}=true and AUTH_TOKEN is unset: every request is accepted without authentication.`
    );
    if (!isLoopbackHost(host)) {
      warnings.push('The open bridge is bound to a non-loopback address and is reachable from the network.');
    }
  }

  return {
    ok: true,
    warnings,
    config: {
      authToken: token.length > 0 ? token : undefined,
      authTokens: tokens,
      maxSessionsTotal,
      maxSessionsPerPrincipal,
      sessionIdleTimeoutMs,
      allowUnauthenticatedHttp,
      minAuthTokenLength,
      host,
      port,
      allowedHosts: [...allowedHosts],
      allowedOrigins: [...allowedOrigins]
    }
  };
}

/**
 * Exact membership check of a `Host` header against the allow-list.
 * A missing, malformed (whitespace, userinfo, path...) or unlisted value is
 * rejected. An allow-list entry without a port matches any port.
 */
export function isAllowedHost(
  hostHeader: string | undefined,
  allowedHosts: readonly string[]
): boolean {
  if (typeof hostHeader !== 'string' || hostHeader.length === 0) {
    return false;
  }
  const value = hostHeader.toLowerCase();
  const match = HOST_HEADER_PATTERN.exec(value);
  if (!match) {
    return false;
  }
  const name = match[1];
  const port = match[2];
  if (port !== undefined && Number(port) > 65535) {
    return false;
  }
  return allowedHosts.includes(value) || allowedHosts.includes(name);
}

/**
 * Exact membership check of an `Origin` header. An ABSENT header is allowed
 * (non-browser clients send none); a PRESENT header must be listed. `null`,
 * the empty string and anything unlisted are rejected.
 */
export function isAllowedOrigin(
  originHeader: string | undefined,
  allowedOrigins: readonly string[]
): boolean {
  if (originHeader === undefined) {
    return true;
  }
  if (typeof originHeader !== 'string' || originHeader.length === 0) {
    return false;
  }
  return allowedOrigins.includes(originHeader.toLowerCase());
}

/** Security headers sent on every response. Built once from the corrected manager. */
const BASE_HEADERS: Readonly<Record<string, string>> = (() => {
  const manager = new SecurityHeadersManager({
    enableHSTS: false, // plain HTTP: HSTS is only meaningful over TLS
    healthcareCompliant: true
  });
  return {
    ...manager.generateHeaders(),
    // Guaranteed regardless of manager configuration.
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store'
  };
})();

const CORS_MANAGER = new SecurityHeadersManager({ enableHSTS: false });

/** Headers for every response, plus CORS headers only for an allow-listed Origin. */
export function buildResponseHeaders(
  requestOrigin: string | undefined,
  allowedOrigins: readonly string[]
): Record<string, string> {
  return {
    ...BASE_HEADERS,
    ...CORS_MANAGER.generateCORSHeaders(allowedOrigins, requestOrigin)
  };
}

/** Result of authenticating a request. */
export interface AuthResult {
  allowed: boolean;
  principal?: ServicePrincipal;
  /** sha256 hex of the verified token. Session ownership is bound to it. */
  fingerprint?: string;
}

/** The part of an SSE transport the POST route needs. */
export interface PostTarget {
  handlePostMessage(req: IncomingMessage, res: ServerResponse, parsedBody?: unknown): Promise<void>;
}

export interface RequestHandlerDeps {
  config: Pick<HttpTransportConfig, 'allowedHosts' | 'allowedOrigins'>;
  authenticate(req: IncomingMessage): AuthResult;
  /** Open an SSE session and connect an MCP server to it. May reject. */
  openSseSession(req: IncomingMessage, res: ServerResponse, auth: AuthResult): Promise<void>;
  /**
   * Return the session only when `auth` is the caller that opened it. A
   * foreign or unknown session must return `undefined` (answered 400).
   */
  getSession(sessionId: string, auth: AuthResult): PostTarget | undefined;
  runAsPrincipal<T>(principal: ServicePrincipal | undefined, fn: () => Promise<T>): Promise<T>;
  /** Receives an error CLASS name only, never the error or request data. */
  onError(errorClass: string): void;
}

/** Thrown for client mistakes that map to a 4xx answer. */
class ClientError extends Error {
  constructor(readonly status: number) {
    super('client error');
    this.name = 'ClientError';
  }
}

function errorClassOf(error: unknown): string {
  if (error instanceof Error) {
    return error.name || error.constructor?.name || 'Error';
  }
  return typeof error;
}

function sendText(res: ServerResponse, status: number, text: string): void {
  if (res.headersSent || res.writableEnded) {
    return;
  }
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(text);
}

/** Parse a request target against a fixed base; the Host header is never used. */
export function parseRequestUrl(rawUrl: string | undefined): URL {
  const target = rawUrl ?? '/';
  // `//host/path` would otherwise re-point the base to another authority.
  if (!target.startsWith('/') || target.startsWith('//')) {
    throw new ClientError(400);
  }
  return new URL(target, 'http://localhost');
}

async function readBody(req: IncomingMessage, limit: number): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    size += buf.length;
    if (size > limit) {
      throw new ClientError(413);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function isJsonContentType(header: string | undefined): boolean {
  return typeof header === 'string' && header.split(';')[0].trim().toLowerCase() === 'application/json';
}

/**
 * Build the request listener. The returned function NEVER rejects: the whole
 * body is inside one try/catch that answers 400/413/500 with a fixed text and
 * reports the error class only.
 */
export function createRequestHandler(
  deps: RequestHandlerDeps
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const { config } = deps;

  return async (req, res) => {
    try {
      const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      const headers = buildResponseHeaders(
        isAllowedOrigin(origin, config.allowedOrigins) ? origin : undefined,
        config.allowedOrigins
      );
      for (const [name, value] of Object.entries(headers)) {
        res.setHeader(name, value);
      }

      if (
        !isAllowedHost(req.headers.host, config.allowedHosts) ||
        !isAllowedOrigin(req.headers.origin, config.allowedOrigins)
      ) {
        sendText(res, 403, 'Forbidden');
        return;
      }

      const url = parseRequestUrl(req.url);
      const method = req.method ?? 'GET';

      if (method === 'OPTIONS') {
        if (res.hasHeader('Access-Control-Allow-Origin')) {
          res.writeHead(204).end();
        } else {
          sendText(res, 404, 'Not Found');
        }
        return;
      }

      if (method === 'GET' && url.pathname === '/healthz') {
        sendText(res, 200, 'ok');
        return;
      }

      const auth = deps.authenticate(req);
      if (!auth.allowed) {
        sendText(res, 401, 'Unauthorized');
        return;
      }

      if (method === 'GET' && url.pathname === '/sse') {
        await deps.openSseSession(req, res, auth);
        return;
      }

      if (method === 'POST' && url.pathname === '/mcp') {
        const sessionId = url.searchParams.get('sessionId');
        const target = sessionId ? deps.getSession(sessionId, auth) : undefined;
        if (!target) {
          sendText(res, 400, 'Bad Request: Invalid session');
          return;
        }

        if (!isJsonContentType(req.headers['content-type'])) {
          sendText(res, 400, 'Bad Request');
          return;
        }
        const raw = await readBody(req, MAX_REQUEST_BODY_BYTES);
        let parsed: unknown;
        try {
          parsed = JSON.parse(raw);
        } catch {
          sendText(res, 400, 'Bad Request');
          return;
        }
        // Validated here so the SDK never echoes the body in an error answer.
        if (!JSONRPCMessageSchema.safeParse(parsed).success) {
          sendText(res, 400, 'Bad Request');
          return;
        }

        // Tool calls arrive here. Enter the identity scope around the
        // dispatch; `undefined` explicitly EXITS any ambient identity.
        await deps.runAsPrincipal(auth.principal, () => target.handlePostMessage(req, res, parsed));
        return;
      }

      sendText(res, 404, 'Not Found');
    } catch (error) {
      try {
        deps.onError(errorClassOf(error));
      } catch {
        // reporting must never take the listener down
      }
      try {
        if (res.headersSent) {
          if (!res.writableEnded) {
            res.end();
          }
        } else if (error instanceof SessionLimitError) {
          sendText(res, 503, 'Service Unavailable');
        } else if (error instanceof ClientError) {
          sendText(res, error.status, error.status === 413 ? 'Payload Too Large' : 'Bad Request');
        } else if (error instanceof TypeError && (error as { code?: string }).code === 'ERR_INVALID_URL') {
          sendText(res, 400, 'Bad Request');
        } else {
          sendText(res, 500, 'Internal Server Error');
        }
      } catch {
        // socket already gone
      }
    }
  };
}

/**
 * Register a process-level `unhandledRejection` handler that reports the error
 * class only and lets the process keep serving. Returns a disposer.
 */
export function installUnhandledRejectionHandler(onError: (errorClass: string) => void): () => void {
  const handler = (reason: unknown): void => {
    try {
      onError(errorClassOf(reason));
    } catch {
      // never throw from the handler
    }
  };
  process.on('unhandledRejection', handler);
  return () => {
    process.off('unhandledRejection', handler);
  };
}
