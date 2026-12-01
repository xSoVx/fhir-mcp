#!/usr/bin/env node
import { createServer, ServerResponse } from 'node:http';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createCore, RequestScopedCore } from './core.js';
import { formatUpstreamForBanner } from './startup-config.js';
import {
  AuthResult,
  createRequestHandler,
  installUnhandledRejectionHandler,
  parseHttpTransportConfig
} from './http-listener.js';
import {
  createTokenAuthenticator,
  OPEN_BRIDGE_FINGERPRINT,
  SessionLimitError,
  SessionRegistry,
  SSE_KEEP_ALIVE_INTERVAL_MS
} from './session-registry.js';
import { AuditLogger } from './security/audit-logger.js';
import {
  ServicePrincipal,
  servicePrincipalsFromEnv,
  describePrincipal,
  PRINCIPAL_ID_ENV,
  PRINCIPAL_SCOPES_ENV
} from './security/identity.js';

/**
 * HTTP/stdio entry point. Everything except the transport and the identity
 * binding lives in `createCore` (task 16.2).
 *
 * Identity: unlike stdio, the HTTP bridge HAS a caller-authentication channel.
 * The principal is bound per request (see runHttp), and ONLY when the bearer
 * token was actually verified:
 *
 *   * AUTH_TOKEN unset -> authenticate() still returns true (open deployment)
 *     but binds NO principal. An unauthenticated deployment must not gain PHI
 *     access merely because a principal is configured. Both an identity AND
 *     proof of it are required.
 *   * No principal configured -> nothing to bind; the request is anonymous.
 *
 * Principals are built in runHttp(), one per configured AUTH_TOKEN entry.
 */
async function runHttp(core: RequestScopedCore): Promise<void> {
  const { config, auditLogger, identityProvider } = core;

  // Fail closed before listen(): unset/short AUTH_TOKEN, bad HOST/PORT and
  // bad allow-lists all exit here. Messages name variables, never values.
  const parsed = parseHttpTransportConfig(core.env);
  if (!parsed.ok) {
    for (const message of parsed.errors) {
      console.error(`FATAL: ${message}`);
    }
    process.exit(1);
  }
  const httpConfig = parsed.config;
  for (const warning of parsed.warnings) {
    console.error(`WARNING: ${warning}`);
  }
  const port = httpConfig.port;
  const bindHost = httpConfig.host;

  // One Principal per configured token (Requirement 5.19). Misconfiguration
  // is a startup error that names variables, never values.
  let principals: ReturnType<typeof servicePrincipalsFromEnv>;
  try {
    principals = servicePrincipalsFromEnv(httpConfig.authTokens.length, core.env);
  } catch (error) {
    console.error(`FATAL: ${error instanceof Error ? error.message : 'invalid service identity configuration'}`);
    process.exit(1);
  }
  const authorize = createTokenAuthenticator(
    httpConfig.authTokens.map((token, index) => ({ token, principal: principals[index] }))
  );
  const servicePrincipals = principals.filter((p): p is ServicePrincipal => p !== undefined);

  interface LiveSession {
    transport: SSEServerTransport;
    res: ServerResponse;
  }
  const sessions = new SessionRegistry<LiveSession>({
    maxTotal: httpConfig.maxSessionsTotal,
    maxPerOwner: httpConfig.maxSessionsPerPrincipal,
    idleTimeoutMs: httpConfig.sessionIdleTimeoutMs,
    onExpire: (record) => {
      void record.value.transport.close().catch(() => undefined);
    }
  });

  // Idle sweep and SSE keep-alive comments. Both timers are unref'd so they
  // never hold the process open.
  const sweepTimer = setInterval(
    () => sessions.expireIdle(),
    Math.max(1000, Math.min(60_000, Math.floor(httpConfig.sessionIdleTimeoutMs / 2)))
  );
  sweepTimer.unref();
  const keepAliveTimer = setInterval(() => {
    for (const { res } of sessions.values()) {
      if (!res.writableEnded && !res.destroyed) {
        res.write(': keep-alive\n\n');
      }
    }
  }, SSE_KEEP_ALIVE_INTERVAL_MS);
  keepAliveTimer.unref();

  // A stray rejection must not terminate the process or leak its message.
  installUnhandledRejectionHandler((errorClass) => {
    console.error(`unhandledRejection: ${errorClass}`);
    auditLogger.log({
      operation: 'http.unhandled_rejection',
      success: false,
      error: errorClass
    });
  });

  const handler = createRequestHandler({
    config: httpConfig,
    authenticate: (req) => authorize(req.headers.authorization),
    // Only the caller whose token opened the session may POST into it.
    getSession: (sessionId, auth) => sessions.lookup(sessionId, auth.fingerprint)?.transport,
    runAsPrincipal: (principal, fn) => identityProvider.runWithPrincipal(principal, fn),
    onError: (errorClass) => {
      console.error(`http.request error: ${errorClass}`);
      auditLogger.log({
        operation: 'http.request',
        success: false,
        error: errorClass
      });
    },
    openSseSession: async (req, res, auth: AuthResult) => {
      const transport = new SSEServerTransport('/mcp', res);
      const fingerprint = auth.fingerprint ?? OPEN_BRIDGE_FINGERPRINT;
      // Per-principal cap keys on the Principal id, or on the token when no
      // Principal is bound. Never on a request-supplied value.
      const ownerKey = auth.principal ? `principal:${auth.principal.id}` : `token:${fingerprint}`;
      const admitted = sessions.admit(transport.sessionId, ownerKey, fingerprint, { transport, res });
      if (!admitted.ok) {
        // Nothing has been written to `res` yet; the listener answers 503.
        throw new SessionLimitError(admitted.reason === 'owner' ? 'owner' : 'total');
      }

      transport.onclose = () => {
        sessions.remove(transport.sessionId);
      };

      // `connect()` calls `transport.start()` itself. The previous code
      // called start() first and then connect(), so the SDK threw
      // "SSEServerTransport already started!" out of an async handler with
      // no catch - which terminated the whole process on the FIRST SSE
      // connection.
      //
      // The SSE session id is the stable connection id; the socket peer is
      // the remote address. Both come from the transport, never from the
      // request body or per-call strings. One MCP Server per session.
      try {
        await core.createMcpServer({
          connectionId: transport.sessionId,
          remoteAddress: req.socket.remoteAddress
        }).connect(transport);
      } catch (error) {
        // Do not leave a half-open session registered; the listener's
        // catch answers an error status (or ends the stream) and keeps serving.
        sessions.remove(transport.sessionId);
        throw error;
      }
    }
  });

  const httpServer = createServer((req, res) => {
    void handler(req, res);
  });

  httpServer.on('error', (error) => {
    console.error(`FATAL: HTTP server error: ${AuditLogger.errorClass(error)}`);
    process.exit(1);
  });
  httpServer.listen(port, bindHost, () => {
    console.error(`FHIR-MCP HTTP server started on ${bindHost}:${port}`);
    console.error(`FHIR Base URL: ${formatUpstreamForBanner(config.fhir.baseUrl)}`);
    console.error(`Terminology Base URL: ${formatUpstreamForBanner(config.terminology.baseUrl)}`);
    console.error(`PHI Protection Mode: ${config.security.phiMode}`);
    console.error(`Audit Logging: ${config.security.enableAudit ? 'ENABLED' : 'DISABLED'}`);
    const authEnabled = httpConfig.authTokens.length > 0;
    console.error(`Authentication: ${authEnabled ? `ENABLED (${httpConfig.authTokens.length} token(s))` : 'DISABLED'}`);
    console.error(
      `Sessions: max ${httpConfig.maxSessionsTotal} total, ${httpConfig.maxSessionsPerPrincipal} per principal, ` +
      `idle timeout ${httpConfig.sessionIdleTimeoutMs} ms`
    );
    if (servicePrincipals.length === 0) {
      console.error(`Caller Identity: ${describePrincipal(undefined)}`);
    }
    for (const principal of servicePrincipals) {
      console.error(`Caller Identity: ${describePrincipal(principal)}`);
    }
    if (servicePrincipals.length > 0 && !authEnabled) {
      console.error(
        `     ↳ ${PRINCIPAL_ID_ENV} is configured but AUTH_TOKEN is not, so no ` +
        'request can be verified and the principal is never bound. PHI-bearing ' +
        'resources stay denied. Set AUTH_TOKEN to activate the identity.'
      );
    } else if (servicePrincipals.length === 0) {
      console.error(
        `     ↳ no ${PRINCIPAL_ID_ENV} configured; PHI-bearing resources will be ` +
        `denied before masking runs. Set ${PRINCIPAL_ID_ENV}, ` +
        `${PRINCIPAL_SCOPES_ENV} and AUTH_TOKEN to enable masked PHI access.`
      );
    }
    console.error(`SSE Endpoint: http://${bindHost.includes(':') ? `[${bindHost}]` : bindHost}:${port}/sse`);
    console.error(`MCP Endpoint: http://${bindHost.includes(':') ? `[${bindHost}]` : bindHost}:${port}/mcp`);
    console.error(`Health Check: http://${bindHost.includes(':') ? `[${bindHost}]` : bindHost}:${port}/healthz`);
  });
}

async function runStdio(core: RequestScopedCore): Promise<void> {
  const { config } = core;
  // The stdio pipe is one connection for the life of the process.
  const server = core.createMcpServer(core.createStdioConnection());
  await server.connect(new StdioServerTransport());

  console.error('FHIR-MCP server started with enhanced security (STDIO mode)');
  console.error('Caller Identity: none (this entry point binds identity per verified HTTP request; stdio mode has no request to verify)');
  console.error(`FHIR Base URL: ${formatUpstreamForBanner(config.fhir.baseUrl)}`);
  console.error(`Terminology Base URL: ${formatUpstreamForBanner(config.terminology.baseUrl)}`);
  console.error(`PHI Protection Mode: ${config.security.phiMode}`);
  console.error(`Audit Logging: ${config.security.enableAudit ? 'ENABLED' : 'DISABLED'}`);
}

// Compose, then start the requested transport (`MCP_TRANSPORT`, read by the core).
const core = createCore({ identity: 'request-scoped' });

if (core.transport === 'http') {
  runHttp(core).catch((error) => {
    console.error(`FATAL: HTTP startup failed: ${AuditLogger.errorClass(error)}`);
    process.exit(1);
  });
} else {
  runStdio(core).catch(console.error);
}
