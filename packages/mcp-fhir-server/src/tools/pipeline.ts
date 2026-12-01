import type { FhirProvider } from '../providers/fhir-provider.js';
import type { TerminologyProvider } from '../providers/terminology-provider.js';
import { AuditLogger } from '../security/audit-logger.js';
import { ACCESS_DENIED_MESSAGE, clientMessageFor } from '../security/denial-reasons.js';
import type { IdentityProvider, ServicePrincipal } from '../security/identity.js';
import type { PhiGuard } from '../security/phi-guard.js';
import type { SecurityMiddleware } from '../security/security-middleware.js';
import type { FhirResource } from '../types/fhir.js';
import { authorizeAndPrepare, GateDecision } from './security-gate.js';
import { clientErrorDetail, correlationFor } from './error-reply.js';
import { TOOL_REGISTRY, ToolDefinition } from './tool-registry.js';
import type {
  ConnectionContext,
  ExecutorContext,
  Finalized,
  MaskingService,
  MaskOutcome,
  PrincipalSummary,
  ToolResult
} from './tool-types.js';

/**
 * The pipeline runner (task 16.4, design finding F2, invariant S1).
 *
 * `PipelineRunner.run` is the ONLY way a tool executes. For every registered
 * tool it runs the documented stages in order:
 *
 *   1-8  connection id, registry lookup, identity, permission DERIVED FROM THE
 *        REGISTRY RECORD (including `requiredReadGrant(resourceType)`), audit
 *        refusal for writes, one schema parse, write rules, the separate
 *        restricted grant, then rate limit and security checks
 *        (`authorizeAndPrepare`, which holds the stage logic and the fixed
 *        denial replies);
 *   9    the executor, with validated input and an `ExecutorContext` only;
 *   10   masking and reply shaping through the record's `finalize` hook, with a
 *        masking facility bound to this request's principal and connection;
 *   11   audit emission with the request's one traceId, principal id and
 *        connection id.
 *
 * Errors surface as fixed replies by error class (`Label: <HTTP status | class>`),
 * never as `error.message`. The runner is the only module of the tool layer that
 * touches the PHI guard and the audit logger; executors and hooks cannot.
 */

export interface PipelineDependencies {
  readonly identityProvider: IdentityProvider;
  readonly securityMiddleware: SecurityMiddleware;
  readonly auditLogger: AuditLogger;
  readonly phiGuard: PhiGuard;
  readonly providers: { readonly fhir: FhirProvider; readonly terminology: TerminologyProvider };
  /** Defaults to the shipped `TOOL_REGISTRY`; tests inject a spy registry. */
  readonly registry?: ReadonlyMap<string, ToolDefinition>;
}

const errorReply = (text: string): ToolResult => ({ content: [{ type: 'text', text }], isError: true });

function summarize(principal: ServicePrincipal | undefined): PrincipalSummary | undefined {
  if (!principal) return undefined;
  return Object.freeze({ id: principal.id, permissions: Object.freeze([...principal.permissions]) });
}

export class PipelineRunner {
  private readonly registry: ReadonlyMap<string, ToolDefinition>;

  constructor(private readonly deps: PipelineDependencies) {
    this.registry = deps.registry ?? TOOL_REGISTRY;
  }

  /** Names this runner dispatches, in registration order. */
  toolNames(): string[] {
    return Array.from(this.registry.keys());
  }

  /**
   * Run one tool call through every stage. An unknown name throws the fixed
   * `Unknown tool` error (the caller-controlled name is never echoed).
   */
  async run(name: string, rawArgs: unknown, connection: ConnectionContext): Promise<ToolResult> {
    const definition = this.registry.get(name);
    if (!definition) {
      throw new Error('Unknown tool');
    }

    const { auditLogger } = this.deps;

    // Stages 1-8.
    const decision: GateDecision = await authorizeAndPrepare(
      {
        toolName: definition.name,
        connectionId: connection?.connectionId,
        remoteAddress: connection?.remoteAddress,
        rawArgs
      },
      {
        identityProvider: this.deps.identityProvider,
        securityMiddleware: this.deps.securityMiddleware,
        auditLogger,
        auditEnabled: auditLogger.enabled === true,
        registry: this.registry
      }
    );
    if (!decision.allowed) {
      // Fixed client-facing denial, from the one reason -> text table. Never
      // echoes input, reason code or argument values.
      return errorReply(decision.message ?? ACCESS_DENIED_MESSAGE);
    }

    const correlation = correlationFor(decision, connection);
    const principal = summarize(decision.principal);
    const input = decision.validatedInput;
    const spec = definition.audit;

    try {
      // Stage 9: call upstream. Nothing but validated input and the context goes in.
      const context: ExecutorContext = Object.freeze({
        fhir: this.deps.providers.fhir,
        terminology: this.deps.providers.terminology,
        traceId: decision.traceId,
        principal
      });
      const data = await definition.executor(input, context);

      // Stage 10: mask and shape.
      const finalized: Finalized = await definition.finalize({
        input,
        data,
        principal,
        masking: this.maskingFor(decision, connection)
      });

      // Stage 11: audit, then reply.
      if (!finalized.ok) {
        // The caller was admitted (stages 1-8 passed), so the table decides the text.
        this.audit(spec, false, finalized, finalized.denial, correlation);
        return errorReply(clientMessageFor(finalized.denial, true));
      }
      this.audit(spec, true, finalized, undefined, correlation);
      return { content: [{ type: 'text', text: finalized.text }] };
    } catch (error) {
      const errorClass = AuditLogger.errorClass(error);
      if (spec.family === 'fhir') {
        auditLogger.logFhirOperation(
          spec.operation, spec.failureResourceType, undefined, false, errorClass, undefined, correlation
        );
      } else {
        auditLogger.logTerminologyOperation(spec.operation, false, errorClass, undefined, correlation);
      }
      return errorReply(`${definition.failureLabel}: ${clientErrorDetail(error)}`);
    }
  }

  /** Masking facility bound to this request: the guard sees this principal and this connection only. */
  private maskingFor(decision: GateDecision, connection: ConnectionContext): MaskingService {
    const { phiGuard, auditLogger } = this.deps;
    const principal = decision.principal;
    const correlation = correlationFor(decision, connection);
    return {
      maskResource: (resource: FhirResource): Promise<MaskOutcome> =>
        phiGuard.authorizeAndMaskResource(resource, principal, 'read', connection.connectionId),
      recordMaskingFailure: (resource, error, stage) => {
        auditLogger.logMaskingFailure({
          resourceType: resource?.resourceType,
          resourceId: resource?.id,
          errorName: error instanceof Error ? error.name : 'unknown',
          stage
        }, correlation);
      }
    };
  }

  private audit(
    spec: ToolDefinition['audit'],
    success: boolean,
    finalized: Finalized,
    error: string | undefined,
    correlation: ReturnType<typeof correlationFor>
  ): void {
    const { auditLogger } = this.deps;
    if (spec.family === 'fhir') {
      auditLogger.logFhirOperation(
        spec.operation,
        finalized.auditResourceType ?? spec.failureResourceType,
        finalized.auditResourceId,
        success,
        error,
        success ? finalized.auditDetails : undefined,
        correlation
      );
    } else {
      auditLogger.logTerminologyOperation(
        spec.operation, success, error, success ? finalized.auditDetails : undefined, correlation
      );
    }
  }
}
