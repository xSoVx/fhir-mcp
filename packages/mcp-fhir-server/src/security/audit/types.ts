export interface AuditEvent {
  timestamp: string;
  traceId: string;
  /** Monotonic within one process (see bootId). */
  seq: number;
  /** Random per-process id; `seq` restarts when this changes. */
  bootId: string;
  /** Present only when AUDIT_CHAIN_KEY is configured. */
  hmacChain?: string;
  sessionId?: string;
  operation: string;
  resourceType?: string;
  resourceId?: string;
  resourceIdHash?: string;
  userId?: string;
  success: boolean;
  error?: string;
  duration?: number;
  metadata?: Record<string, unknown>;
}

/** What a producer hands to `AuditLogger.log()`; the logger adds the rest. */
export type AuditEventInput = Omit<
  AuditEvent,
  'timestamp' | 'traceId' | 'seq' | 'bootId' | 'hmacChain'
> & {
  traceId?: string;
};

/** Request-scoped correlation fields accepted by the typed log helpers. */
export interface AuditCorrelation {
  traceId?: string;
  userId?: string;
  sessionId?: string;
}
