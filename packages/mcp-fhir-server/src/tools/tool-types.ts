import type { FhirProvider } from '../providers/fhir-provider.js';
import type { TerminologyProvider } from '../providers/terminology-provider.js';
import type { DenialReason } from '../security/denial-reasons.js';
import type { FhirResource } from '../types/fhir.js';

/**
 * Shared, dependency-free types for the tool pipeline (task 16.4).
 *
 * Executors and reply-shaping hooks import only this module (and the providers
 * and schemas), never the gate, the PHI guard or the audit logger. That is what
 * lets the structural test assert S1: an executor cannot authorize, mask or
 * audit on its own because it has nothing to do it with.
 */

export type FhirToolName =
  | 'fhir.capabilities'
  | 'fhir.search'
  | 'fhir.read'
  | 'fhir.create'
  | 'fhir.update';

export type TerminologyToolName =
  | 'terminology.expand'
  | 'terminology.lookup'
  | 'terminology.translate';

export type GatePermission = 'patient:read' | 'patient:write' | 'restricted:read' | 'none';

/**
 * Transport-supplied identity of the connection a tool call arrived on.
 * Created once per connection by index.ts / http.ts, never per call.
 */
export interface ConnectionContext {
  connectionId: string;
  remoteAddress?: string;
}

/** MCP tool result shape returned by every tool. */
export interface ToolResult {
  [key: string]: unknown;
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

/** What an executor or a reply hook may know about the caller. A frozen copy, never the live principal. */
export interface PrincipalSummary {
  readonly id: string;
  readonly permissions: readonly string[];
}

/**
 * Everything an executor receives besides its validated input. It carries the
 * upstream providers and the request's trace id. It carries no gate, PHI guard,
 * audit logger, security middleware, identity provider or raw principal.
 */
export interface ExecutorContext {
  readonly fhir: FhirProvider;
  readonly terminology: TerminologyProvider;
  readonly traceId: string;
  readonly principal: PrincipalSummary | undefined;
}

/** Outcome of authorizing and masking one resource. Mirrors the guard's result. */
export interface MaskOutcome {
  authorized: boolean;
  maskedResource?: FhirResource;
  reason?: string;
}

/**
 * The runner's masking facility, handed to reply hooks. It is bound to the
 * request's principal and connection, so a hook cannot pick a different caller.
 */
export interface MaskingService {
  /** Authorize and mask one resource for this request's principal. Throws if the guard throws. */
  maskResource(resource: FhirResource): Promise<MaskOutcome>;
  /** Record a masking failure by class only (never the error object or the resource). */
  recordMaskingFailure(resource: FhirResource | undefined, error: unknown, stage: string): void;
}

export interface FinalizeContext<I = unknown> {
  readonly input: I;
  /** Unmasked data exactly as the executor returned it. */
  readonly data: unknown;
  readonly principal: PrincipalSummary | undefined;
  readonly masking: MaskingService;
}

/** The shaped reply plus what the runner should put in the audit record. */
export type Finalized = FinalizedOk | FinalizedDenied;

interface FinalizedBase {
  auditResourceType?: string;
  auditResourceId?: string;
  auditDetails?: Record<string, unknown>;
}

export interface FinalizedOk extends FinalizedBase {
  ok: true;
  text: string;
}

/**
 * A hook that withholds the reply names a typed reason and supplies NO text:
 * the runner replies with the fixed client text for that reason and audits the
 * reason code. A hook therefore cannot put an engine reason or any request
 * content into the client reply.
 */
export interface FinalizedDenied extends FinalizedBase {
  ok: false;
  denial: DenialReason;
}

/** Which audit helper and operation name the runner uses for a tool. */
export type AuditSpec =
  | { family: 'fhir'; operation: string; failureResourceType: string }
  | { family: 'terminology'; operation: string };
