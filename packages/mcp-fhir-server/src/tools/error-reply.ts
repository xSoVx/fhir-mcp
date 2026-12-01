import { AuditLogger, AuditCorrelation } from '../security/audit-logger.js';
import { ConnectionContext, GateDecision } from './security-gate.js';

/**
 * Client-facing detail for a failed tool call: the HTTP status of an upstream
 * response, or the error class. Never `error.message`, which routinely quotes
 * the resource or the upstream URL (finding M-13).
 */
export function clientErrorDetail(error: unknown): string {
  const status = (error as { response?: { status?: unknown } } | null | undefined)?.response?.status;
  if (typeof status === 'number' && Number.isInteger(status) && status >= 100 && status <= 599) {
    return `HTTP ${status}`;
  }
  return AuditLogger.errorClass(error);
}

/** Correlation shared by every audit record of one request. */
export function correlationFor(
  decision: Pick<GateDecision, 'traceId' | 'principal'>,
  connection: ConnectionContext | undefined
): AuditCorrelation {
  return {
    traceId: decision.traceId,
    userId: decision.principal?.id,
    sessionId: connection?.connectionId
  };
}
