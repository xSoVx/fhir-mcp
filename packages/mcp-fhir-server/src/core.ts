import { randomUUID } from 'node:crypto';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  Tool
} from '@modelcontextprotocol/sdk/types.js';
import { FhirProvider } from './providers/fhir-provider.js';
import { TerminologyProvider } from './providers/terminology-provider.js';
import { PhiGuard } from './security/phi-guard.js';
import { AuditLogger } from './security/audit-logger.js';
import { SecurityMiddleware } from './security/security-middleware.js';
import { phiStrictRateLimit } from './security/rate-limiter.js';
import {
  IdentityProvider,
  RequestScopedIdentityProvider,
  ServicePrincipal,
  StaticIdentityProvider,
  servicePrincipalFromEnv
} from './security/identity.js';
import { StartupConfig, validateStartup } from './startup-config.js';
import { PipelineRunner } from './tools/pipeline.js';
import { ConnectionContext } from './tools/security-gate.js';
import { publishedTools } from './tools/tool-registry.js';
import { FhirMcpConfig } from './types/config.js';
import { SERVER_VERSION } from './version.js';

/**
 * Composition root (task 16.2, design finding F1).
 *
 * `createCore` is the one place that wires the audit logger, startup
 * validation, providers, PHI guard, security middleware (including the
 * `phi_strict` rate-limit override), identity provider and the pipeline runner,
 * and the one place that owns the tool list and the dispatch function. The
 * entry points (`index.ts` for stdio with a static service principal,
 * `http.ts` for per-request principals) differ only in transport and in how
 * identity is bound.
 *
 * It is also the one reader of the server-settings environment variables
 * (`ENABLE_AUDIT`, `FHIR_TOKEN`, `TERMINOLOGY_TOKEN`, `MCP_TRANSPORT`, and,
 * through `validateStartup` and `servicePrincipalFromEnv`, the PHI mode,
 * upstream URLs and service identity). Intentional exceptions elsewhere in
 * `src`: the HTTP listener's own config parser (`parseHttpTransportConfig`,
 * fed `core.env`), the audit logger's key and sink settings
 * (`AUDIT_HASH_KEY`, `AUDIT_CHAIN_KEY` and `AUDIT_SINK`, owned by the logger so
 * key material never leaves it) and the `NODE_ENV` check in `security-headers.ts`.
 */

/** How the caller's identity is bound to a connection. */
export type IdentityBinding = 'static-service-principal' | 'request-scoped';

export interface CoreOptions {
  identity: IdentityBinding;
  /** Environment to read. Defaults to `process.env`. */
  env?: NodeJS.ProcessEnv;
}

export type TransportMode = 'stdio' | 'http';

export interface Core {
  readonly env: NodeJS.ProcessEnv;
  readonly config: FhirMcpConfig;
  readonly startup: StartupConfig;
  /** Requested transport (`MCP_TRANSPORT`): `http` only when set to exactly `http`. */
  readonly transport: TransportMode;
  readonly auditLogger: AuditLogger;
  readonly securityMiddleware: SecurityMiddleware;
  readonly identityProvider: IdentityProvider;
  /** The single published tool list, in registration order. */
  listTools(): Tool[];
  /** Names of the tools `callTool` dispatches, in `listTools()` order. */
  toolNames(): string[];
  /**
   * The single dispatch function: hands the call to the pipeline runner.
   * Unknown names throw a fixed `Unknown tool` error (the caller-controlled
   * name is never echoed). Any thrown failure is audited by error class against
   * the connection id, then rethrown.
   */
  callTool(name: string, args: unknown, connection: ConnectionContext): Promise<unknown>;
  /**
   * One MCP `Server` per transport. `Server.connect()` stores a single
   * transport, so sharing one instance across concurrent SSE sessions would
   * deliver replies to whichever caller connected last.
   */
  createMcpServer(connection: ConnectionContext): Server;
  /** Mint a connection context for the stdio pipe (one connection per process). */
  createStdioConnection(): ConnectionContext;
}

export type StaticCore = Core & {
  readonly identityProvider: StaticIdentityProvider;
  readonly servicePrincipal: ServicePrincipal | undefined;
};

export type RequestScopedCore = Core & {
  readonly identityProvider: RequestScopedIdentityProvider;
};

export function createCore(options: CoreOptions & { identity: 'static-service-principal' }): StaticCore;
export function createCore(options: CoreOptions & { identity: 'request-scoped' }): RequestScopedCore;
export function createCore(options: CoreOptions): Core;
export function createCore(options: CoreOptions): Core {
  const env = options.env ?? process.env;
  const enableAudit = env.ENABLE_AUDIT !== 'false';

  // The logger is built first so the startup check can write its audit record.
  // Trusted PHI mode exits here unless explicitly acknowledged.
  const auditLogger = new AuditLogger(enableAudit);
  const startup = validateStartup({ env, auditLogger });

  const config: FhirMcpConfig = {
    fhir: { baseUrl: startup.fhirBaseUrl, bearerToken: env.FHIR_TOKEN },
    terminology: { baseUrl: startup.terminologyBaseUrl, bearerToken: env.TERMINOLOGY_TOKEN },
    security: {
      // Parsed by validateStartup, never cast: a typo in PHI_MODE is a startup error.
      phiMode: startup.phiMode,
      enableAudit
    }
  };

  // Identity binding. Static: the operator-declared service identity (stdio has
  // no per-request channel; throws on a malformed declaration, undefined when
  // nothing is declared). Request-scoped: the transport binds a verified
  // principal per request and an unbound request is anonymous.
  let servicePrincipal: ServicePrincipal | undefined;
  let identityProvider: IdentityProvider;
  if (options.identity === 'static-service-principal') {
    servicePrincipal = servicePrincipalFromEnv(env);
    identityProvider = new StaticIdentityProvider(servicePrincipal);
  } else {
    identityProvider = new RequestScopedIdentityProvider();
  }

  const fhirProvider = new FhirProvider(config.fhir.baseUrl, config.fhir.bearerToken);
  const terminologyProvider = new TerminologyProvider(config.terminology.baseUrl, config.terminology.bearerToken);

  const phiGuard = new PhiGuard(
    { mode: config.security.phiMode, maskFields: [], removeFields: [] },
    auditLogger
  );

  const securityMiddleware = new SecurityMiddleware(
    {
      enableRateLimiting: true,
      enableAuditLogging: config.security.enableAudit,
      healthcareCompliant: true,
      rateLimitOverrides: {
        // Keyed on connectionId and capped at the phi_access ceiling.
        phi_strict: phiStrictRateLimit(config.security.phiMode)
      }
    },
    auditLogger
  );

  // The tool list comes from the registry (tool-registry.ts) and every call goes
  // through the one pipeline runner (pipeline.ts, task 16.4). The core supplies
  // the runner's collaborators and never invokes an executor itself.
  const runner = new PipelineRunner({
    identityProvider,
    securityMiddleware,
    auditLogger,
    phiGuard,
    providers: { fhir: fhirProvider, terminology: terminologyProvider }
  });
  const published = publishedTools();

  const listTools = (): Tool[] => [...published];

  const callTool = async (name: string, args: unknown, connection: ConnectionContext): Promise<unknown> => {
    try {
      // Unknown names throw the fixed `Unknown tool` error (never echoed).
      return await runner.run(name, args, connection);
    } catch (error) {
      auditLogger.log({
        operation: name,
        success: false,
        sessionId: connection.connectionId,
        error: AuditLogger.errorClass(error)
      });
      throw error;
    }
  };

  const createMcpServer = (connection: ConnectionContext): Server => {
    const server = new Server(
      { name: 'fhir-mcp', version: SERVER_VERSION },
      { capabilities: { tools: {} } }
    );
    server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: listTools() }));
    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { name, arguments: args } = request.params;
      return (await callTool(name, args, connection)) as never;
    });
    return server;
  };

  const core = {
    env,
    config,
    startup,
    transport: (env.MCP_TRANSPORT || 'stdio') === 'http' ? 'http' : 'stdio',
    auditLogger,
    securityMiddleware,
    identityProvider,
    listTools,
    toolNames: () => published.map((t) => t.name),
    callTool,
    createMcpServer,
    createStdioConnection: (): ConnectionContext => ({
      connectionId: `stdio-${randomUUID()}`,
      remoteAddress: undefined
    })
  } as Core;

  if (options.identity === 'static-service-principal') {
    return Object.assign(core, { servicePrincipal }) as StaticCore;
  }
  return core;
}
