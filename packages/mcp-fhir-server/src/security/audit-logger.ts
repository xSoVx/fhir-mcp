import {
  AUDIT_HASH_PATTERN,
  AUDIT_HASH_PREFIX,
  assignSequenceAndChain,
  hashIdentifier,
  initAuditKeys,
  rotateHashKey
} from './audit/key-chain.js';
import {
  ERROR_UNRECOGNISED,
  OPERATION_UNKNOWN,
  RESOURCE_TYPE_UNKNOWN,
  RESOURCE_TYPE_UNRECOGNISED,
  VALUE_UNRECOGNISED,
  errorClass,
  safeCode,
  safeError,
  safeOperation,
  safeResourceType,
  safeUrl,
  shapeAuditRecord
} from './audit/record-shaping.js';
import { emit, failFatal, warnAuditDisabledOnce } from './audit/sink.js';
import type { AuditCorrelation, AuditEvent, AuditEventInput } from './audit/types.js';

/**
 * AuditLogger: the facade over three parts, each in `./audit/`:
 *
 *   - record shaping  (`record-shaping.ts`): the allow-lists and `safe*` constraints
 *   - key and chain   (`key-chain.ts`): hash key, bootId, `seq`, HMAC chain
 *   - sink            (`sink.ts`): the only code that touches the console
 *
 * The constructor and the method signatures are unchanged, and every name this
 * module used to export is still exported from here.
 */
export {
  AUDIT_HASH_PATTERN,
  AUDIT_HASH_PREFIX,
  ERROR_UNRECOGNISED,
  OPERATION_UNKNOWN,
  RESOURCE_TYPE_UNKNOWN,
  RESOURCE_TYPE_UNRECOGNISED,
  VALUE_UNRECOGNISED
};
export type { AuditCorrelation, AuditEvent };

export class AuditLogger {
  private enableAudit: boolean;

  /** Whether records are written. The gate refuses Write_Tools when false. */
  get enabled(): boolean {
    return this.enableAudit;
  }

  constructor(enableAudit: boolean = true) {
    this.enableAudit = enableAudit;

    if (!enableAudit) {
      // Audit off is a legitimate configuration but a loud one: the operator
      // should never discover it from an empty log. Once per process.
      warnAuditDisabledOnce();
      return;
    }

    // Resolve eagerly so a bad key is a startup failure, not a surprise at the
    // first PHI read. Messages name the variable, never its value.
    try {
      initAuditKeys();
    } catch (e) {
      failFatal(e instanceof Error ? e.message : 'invalid audit key configuration');
    }
  }

  log(event: AuditEventInput) {
    if (!this.enableAudit) return;

    const auditEvent = shapeAuditRecord(event);

    // seq, and the chain link over the finished record, are assigned in one
    // synchronous block so concurrent callers cannot interleave them.
    assignSequenceAndChain(auditEvent);

    emit(JSON.stringify(auditEvent));
  }

  /**
   * `correlation` is OPTIONAL and last, so every existing call site keeps
   * compiling. Task 9.4 supplies the gate's traceId/principal/session.
   */
  logFhirOperation(
    operation: string,
    resourceType: string,
    resourceId?: string,
    success: boolean = true,
    error?: string,
    metadata?: Record<string, unknown>,
    correlation?: AuditCorrelation
  ) {
    this.log({
      operation: `fhir.${operation}`,
      resourceType,
      resourceId,
      success,
      error,
      metadata,
      ...correlation
    });
  }

  logTerminologyOperation(
    operation: string,
    success: boolean = true,
    error?: string,
    metadata?: Record<string, unknown>,
    correlation?: AuditCorrelation
  ) {
    this.log({
      operation: `terminology.${operation}`,
      success,
      error,
      metadata,
      ...correlation
    });
  }

  /** Constrain `operation`; see `record-shaping.ts`. */
  static safeOperation(value: unknown): string {
    return safeOperation(value);
  }

  /** Constrain `error`; see `record-shaping.ts`. */
  static safeError(value: unknown): string {
    return safeError(value);
  }

  /** Constrain a terminology `url` or `system` to a URI-shaped token. */
  static safeUrl(value: unknown): string {
    return safeUrl(value);
  }

  /** Constrain a terminology `code` to a bounded code-shaped token. */
  static safeCode(value: unknown): string {
    return safeCode(value);
  }

  /** Constrain `resourceType` to the vocabulary this server knows; see `record-shaping.ts`. */
  static safeResourceType(value: unknown): string {
    return safeResourceType(value);
  }

  /** The CLASS of an error, never its message; see `record-shaping.ts`. */
  static errorClass(error: unknown): string {
    return errorClass(error);
  }

  /**
   * Record a PHI masking/authorization failure.
   *
   * Records the *class* of failure only: resource type, a hashed resource id
   * and the error name. The error object itself is never accepted here, and
   * never logged, because a thrown error routinely carries the offending
   * resource directly or in a stack frame.
   */
  logMaskingFailure(failure: {
    resourceType?: string;
    resourceId?: string;
    errorName?: string;
    stage?: string;
  }, correlation?: AuditCorrelation) {
    this.log({
      ...correlation,
      operation: 'phi.masking_failure',
      resourceType: failure.resourceType ?? 'unknown',
      resourceId: failure.resourceId,
      success: false,
      error: failure.errorName ?? 'unknown',
      metadata: {
        stage: failure.stage ?? 'unknown'
      }
    });
  }

  /**
   * KEYED one-way hash of a direct identifier, for correlation without
   * exposure. HMAC-SHA256 under the process audit key, prefixed `AH_`; see
   * `key-chain.ts` for why the key (not the truncation) is the protection and
   * why it is not PHIMaskingEngine's.
   */
  static hashIdentifier(value: string): string {
    return hashIdentifier(value);
  }

  /** Replace the process audit hash key; see `key-chain.ts`. */
  static rotateHashKey(newKey?: Buffer): void {
    rotateHashKey(newKey);
  }
}
