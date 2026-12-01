import { randomUUID } from 'node:crypto';
import { AuditLogger } from '../security/audit-logger.js';
import { IdentityProvider, ServicePrincipal } from '../security/identity.js';
import { SecurityMiddleware, SecurityContext } from '../security/security-middleware.js';
import { PHILevel } from '../types/phi-types.js';
import { levelOf } from '../types/resource-policy.js';
import { DenialReason, clientMessageFor } from '../security/denial-reasons.js';
import { checkBodyLimits } from './body-limits.js';
import { denialReasonFor } from './validation-reasons.js';
import { TOOL_REGISTRY, ToolDefinition, isWriteTool, resolvePermission } from './tool-registry.js';
import type { FhirToolName, TerminologyToolName } from './tool-types.js';

/**
 * The single security decision point for every tool call.
 *
 * Order (Requirements 3.1-3.4, 3.8, 3.12, 6.1, 6.2, 7.1):
 *   1. connectionId present
 *   2. Principal resolved from the IdentityProvider (identity before validation)
 *   3. required permission held (derived from the tool's registry record, never
 *      supplied by the caller), including the separate restricted:read grant
 *      for restricted reads: authorization is settled before any argument is
 *      examined, so an unauthorized caller learns nothing about validity
 *   4. writes refused while audit is off
 *   5. body size and depth limits, checked BEFORE parsing
 *   6. ONE schema parse (the registry record's zod schema). It carries every
 *      argument rule: shapes, search parameters, element names, id and R4
 *      resource-type rules, and for writes the type equality and the write
 *      allow-list. Failure is a fixed "Invalid arguments"; the audit reason is
 *      a code (`invalid_arguments`, or the write-denial code the schema attached)
 *   7. SecurityMiddleware.processRequest (rate limit, compliance) keyed on connectionId
 *   8. one traceId (minted up front so denials carry it too)
 *
 * This is the only argument validator. SecurityMiddleware does not validate.
 *
 * Every failure is a deny with a fixed reason code. No raw message, argument
 * value or exception text ever leaves this module.
 */

// The tool and connection types live in tool-types.ts so that executors can use
// them without importing this module. Re-exported here for existing callers.
export type {
  ConnectionContext,
  FhirToolName,
  GatePermission,
  TerminologyToolName
} from './tool-types.js';

/**
 * What the gate accepts. It deliberately carries NO permission and NO resource
 * type: the permission is derived from the tool's registry record
 * (`resolvePermission`, which includes `requiredReadGrant(resourceType)` for
 * reads) and the resource type from the schema-parsed arguments. A caller that
 * could supply either could downgrade a RESTRICTED read to `patient:read`
 * (the gap recorded against task 16.1), so the request type has no field for it.
 */
export interface GateRequest {
  toolName: FhirToolName | TerminologyToolName;
  /** From the transport, never invented per call. */
  connectionId: string;
  remoteAddress?: string;
  rawArgs: unknown;
}

export interface GateDecision {
  allowed: boolean;
  /** Typed, safe-to-audit reason code, not a message. */
  reason?: DenialReason;
  /** Fixed, client-facing text for the reason (from `clientMessageFor`). Never echoes input. */
  message?: string;
  /** Minted once per request; reuse for every audit call of this request. */
  traceId: string;
  principal?: ServicePrincipal;
  /** The ONLY input to pass onward. Never use the raw args. */
  validatedInput?: unknown;
}

export interface GateDependencies {
  identityProvider: IdentityProvider;
  securityMiddleware: SecurityMiddleware;
  auditLogger: AuditLogger;
  /** Whether audit logging is on. Write tools are refused when it is not. */
  auditEnabled: boolean;
  /** The registry to read permission and schema from. Defaults to the shipped `TOOL_REGISTRY`. */
  registry?: ReadonlyMap<string, ToolDefinition>;
}

function phiLevelFor(resourceType: unknown): PHILevel | undefined {
  return typeof resourceType === 'string' ? levelOf(resourceType) : undefined;
}

export async function authorizeAndPrepare(
  req: GateRequest,
  deps: GateDependencies
): Promise<GateDecision> {
  const traceId = randomUUID();
  let principal: ServicePrincipal | undefined;
  // True once the caller has an identity and has passed the permission stage.
  // Only an admitted caller may be told the distinct rate-limit text.
  let admitted = false;

  const deny = async (
    reason: DenialReason,
    resourceType?: string
  ): Promise<GateDecision> => {
    const message = clientMessageFor(reason, admitted);
    try {
      deps.auditLogger.log({
        operation: 'security.gate_denied',
        success: false,
        traceId,
        userId: principal?.id,
        sessionId: typeof req.connectionId === 'string' ? req.connectionId : undefined,
        resourceType,
        metadata: {
          operation: req.toolName,
          reason,
          accessDenied: true,
          ipAddress: req.remoteAddress
        }
      });
    } catch {
      // An audit failure must not turn a denial into an exception or an allow.
    }
    return { allowed: false, reason, message, traceId, principal };
  };

  try {
    // 1. connectionId
    if (typeof req.connectionId !== 'string' || req.connectionId.length === 0) {
      return await deny('no_connection_id');
    }

    // The registry record is the one source of the schema and the permission.
    const definition = (deps.registry ?? TOOL_REGISTRY).get(req.toolName);
    if (!definition) {
      return await deny('unknown_tool');
    }
    const schema = definition.schema;
    const isWrite = isWriteTool(definition);
    // Derived from the registry record only (writes always need patient:write;
    // reads need requiredReadGrant(resourceType)). Nothing the caller or a
    // handler passes can lower it.
    const requiredPermission = resolvePermission(definition, req.rawArgs);

    // 2. identity, before any validation work
    principal = (deps.identityProvider.resolvePrincipal() as ServicePrincipal | undefined) ?? undefined;

    // 3. permission
    const needsIdentity = requiredPermission !== 'none';
    if (needsIdentity) {
      if (!principal) {
        return await deny('no_principal');
      }
      const base: string = requiredPermission === 'restricted:read'
        ? 'patient:read'
        : requiredPermission;
      if (!principal.permissions.includes(base)) {
        return await deny('permission_denied');
      }
    }

    // 3 (continued). restricted:read is a separate grant on top of the base
    // permission. The type is read from the raw arguments only to name it in the
    // audit record, which sanitises it; it decides nothing here.
    const rawType = (req.rawArgs as { resourceType?: unknown } | null | undefined)?.resourceType;
    const auditType = typeof rawType === 'string' ? rawType : undefined;
    if (requiredPermission === 'restricted:read') {
      if (!principal || !principal.permissions.includes('restricted:read')) {
        return await deny('restricted_permission_denied', auditType);
      }
    }

    // Identity and permission are settled. A tool that needs no permission is
    // still only "admitted" for a caller that has an identity.
    admitted = principal !== undefined;

    // 4. writes are refused while audit is off (fail closed)
    if (isWrite && deps.auditEnabled !== true) {
      return await deny('audit_disabled');
    }

    // 5. body limits, before anything walks the arguments
    if (checkBodyLimits(req.rawArgs) !== null) {
      return await deny('invalid_arguments');
    }

    // 6. one schema parse; the parsed value is all that goes onward
    const parsed = schema.safeParse(req.rawArgs);
    if (!parsed.success) {
      return await deny(denialReasonFor(parsed.error));
    }
    const args = parsed.data as Record<string, unknown>;
    const resourceType = typeof args.resourceType === 'string' ? args.resourceType : undefined;

    // 7. rate limiting and compliance, keyed on connectionId. The middleware
    // never sees the arguments; the resource id is passed only so a refusal can
    // be correlated (it is hashed by the audit logger).
    const context: SecurityContext = {
      userId: principal?.id,
      sessionId: req.connectionId,
      connectionId: req.connectionId,
      ipAddress: req.remoteAddress,
      operation: req.toolName,
      resourceType,
      resourceId: typeof args.id === 'string' ? args.id : undefined,
      phiLevel: phiLevelFor(resourceType)
    };
    const result = await deps.securityMiddleware.processRequest(context);
    if (!result.allowed) {
      // The middleware returns a typed code; an absent one fails closed.
      return await deny(result.reason ?? 'security_check_failed', resourceType);
    }

    return { allowed: true, traceId, principal, validatedInput: args };
  } catch (error) {
    // Class only; never the message.
    try {
      deps.auditLogger.log({
        operation: 'security.gate_error',
        success: false,
        traceId,
        metadata: { operation: req.toolName, errorClass: AuditLogger.errorClass(error) }
      });
    } catch {
      // ignore
    }
    return { allowed: false, reason: 'gate_error', message: clientMessageFor('gate_error', false), traceId };
  }
}
