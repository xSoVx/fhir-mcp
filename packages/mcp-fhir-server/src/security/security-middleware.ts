import { RateLimiter, RateLimitConfig, RateLimitRequest, RateLimitResult, RateLimitStats } from './rate-limiter.js';
import { AuditLogger } from './audit-logger.js';
import { PHILevel } from '../types/phi-types.js';
import type { DenialReason } from './denial-reasons.js';

export interface SecurityMiddlewareConfig {
  enableRateLimiting: boolean;
  enableAuditLogging: boolean;
  healthcareCompliant: boolean;
  customValidationRules?: unknown[];
  rateLimitOverrides?: Record<string, RateLimitConfig>;
  /** IANA time zone for off-hours checks. Defaults to UTC. */
  offHoursTimeZone?: string;
}

export interface SecurityContext {
  userId?: string;
  sessionId: string;
  /** Stable per-connection id from the transport; rate limits are keyed on it. */
  connectionId?: string;
  ipAddress?: string;
  userAgent?: string;
  operation: string;
  resourceType?: string;
  /**
   * Id of the targeted resource, when the tool has one. Used only to correlate
   * a refusal record with it (the audit logger hashes it); never logged raw.
   */
  resourceId?: string;
  phiLevel?: PHILevel;
}

export interface SecurityResult {
  allowed: boolean;
  /** A typed denial code, never free text. Present only when `allowed` is false. */
  reason?: DenialReason;
  rateLimitInfo?: RateLimitResult;
  securityViolations?: string[];
  riskLevel?: 'low' | 'medium' | 'high';
}

/**
 * Security Middleware
 *
 * Rate limiting and the healthcare compliance checks (including the off-hours
 * flag). It does NOT validate input: the pipeline's schema stage
 * (tools/schemas.ts, applied by tools/security-gate.ts) is the one argument
 * validator, and it runs before this middleware does. It owns no response
 * headers either: those belong to the transport (`security-headers.ts`, used by
 * `http-listener.ts`).
 */
export class SecurityMiddleware {
  private rateLimiter: RateLimiter;
  private auditLogger: AuditLogger;
  private config: SecurityMiddlewareConfig;
  private offHoursTimeZone: string;

  constructor(
    config: Partial<SecurityMiddlewareConfig> = {},
    auditLogger?: AuditLogger
  ) {
    this.config = {
      enableRateLimiting: true,
      enableAuditLogging: true,
      healthcareCompliant: true,
      ...config
    };

    // Fails fast on an unknown zone (RangeError) rather than silently
    // evaluating off-hours in the wrong one.
    this.offHoursTimeZone = this.config.offHoursTimeZone ?? 'UTC';
    SecurityMiddleware.hourInZone(new Date(0), this.offHoursTimeZone);

    // Initialize security components
    this.rateLimiter = new RateLimiter();
    this.auditLogger = auditLogger || new AuditLogger(this.config.enableAuditLogging);

    // Apply configuration overrides
    if (this.config.rateLimitOverrides) {
      Object.entries(this.config.rateLimitOverrides).forEach(([name, config]) => {
        this.rateLimiter.addConfig(name, config);
      });
    }
  }

  /**
   * Process security checks for incoming requests
   */
  public async processRequest(context: SecurityContext): Promise<SecurityResult> {
    const startTime = Date.now();
    const violations: string[] = [];
    let riskLevel: 'low' | 'medium' | 'high' = 'low';

    try {
      // 1. Rate Limiting Check
      let rateLimitInfo: RateLimitResult | undefined;
      if (this.config.enableRateLimiting) {
        const rateLimitRequest: RateLimitRequest = {
          userId: context.userId,
          sessionId: context.sessionId,
          connectionId: context.connectionId ?? context.sessionId,
          operation: context.operation,
          resourceType: context.resourceType,
          phiLevel: context.phiLevel,
          ipAddress: context.ipAddress,
          userAgent: context.userAgent
        };

        rateLimitInfo = this.rateLimiter.checkRateLimit(rateLimitRequest);
        
        if (!rateLimitInfo.allowed) {
          await this.auditSecurityDenial('rate_limit_exceeded', context, {
            denialReason: rateLimitInfo.reason,
            remainingRequests: rateLimitInfo.remainingRequests
          });

          return {
            allowed: false,
            reason: rateLimitInfo.reason,
            rateLimitInfo,
            riskLevel: 'high'
          };
        }
      }

      // Input validation is not done here: the pipeline's schema stage
      // validates arguments before this runs, and the request payload is never
      // given to, or logged by, this middleware. Response headers are the
      // transport's concern (http-listener.ts).

      // 4. Additional Healthcare Compliance Checks
      if (this.config.healthcareCompliant) {
        const complianceResult = await this.performComplianceChecks(context);
        if (!complianceResult.compliant) {
          violations.push(...complianceResult.violations);
          riskLevel = complianceResult.riskLevel;

          if (complianceResult.blockRequest) {
            // AUDIT COMPLETENESS. This return had no audit record before it, so
            // a denied Patient read -- the single most reviewable event this
            // control produces -- left no trace at all: fhir-tools returns as
            // soon as `allowed` is false and never reaches logFhirOperation. A
            // refusal that is not recorded cannot be reviewed, and a DLP control
            // whose refusals are invisible cannot be told apart from one that
            // was never consulted.
            await this.auditSecurityDenial(
              'healthcare_compliance_violation',
              context,
              { violationsDetected: complianceResult.violations.length, riskLevel }
            );

            return {
              allowed: false,
              reason: 'compliance_violation',
              securityViolations: complianceResult.violations,
              riskLevel
            };
          }
        }
      }

      // 5. PHI-Specific Security Checks
      if (context.phiLevel && context.phiLevel !== PHILevel.NONE) {
        const phiResult = await this.performPHISecurityChecks(context);
        if (!phiResult.allowed) {
          // Same audit-completeness gap as the compliance branch above.
          await this.auditSecurityDenial('phi_access_denied', context, {
            denialReason: phiResult.reason,
            riskLevel: 'high'
          });

          return {
            allowed: false,
            reason: phiResult.reason ?? 'security_check_failed',
            riskLevel: 'high'
          };
        }
      }

      // Log successful security processing
      if (this.config.enableAuditLogging) {
        await this.auditSecurityEvent('security_check_passed', context, {
          processingTime: Date.now() - startTime,
          riskLevel,
          violationsDetected: violations.length
        });
      }

      return {
        allowed: true,
        rateLimitInfo,
        securityViolations: violations,
        riskLevel
      };

    } catch (error) {
      // The CLASS of the failure, never its message. A message thrown anywhere
      // below this line routinely quotes the resource that caused it.
      await this.auditSecurityDenial('security_processing_error', context, {
        errorClass: AuditLogger.errorClass(error),
        processingTime: Date.now() - startTime
      });

      return {
        allowed: false,
        reason: 'security_check_failed',
        riskLevel: 'high'
      };
    }
  }

  /**
   * Perform healthcare compliance checks
   */
  private async performComplianceChecks(
    context: SecurityContext
  ): Promise<{
    compliant: boolean;
    violations: string[];
    riskLevel: 'low' | 'medium' | 'high';
    blockRequest: boolean;
  }> {
    const violations: string[] = [];
    let riskLevel: 'low' | 'medium' | 'high' = 'low';
    let blockRequest = false;

    // Check for HIPAA compliance requirements
    if (context.phiLevel === PHILevel.IDENTIFIABLE || context.phiLevel === PHILevel.RESTRICTED) {
      if (!context.userId) {
        violations.push('PHI access requires authenticated user');
        riskLevel = 'high';
        blockRequest = true;
      }

      if (!context.sessionId || context.sessionId === 'anonymous') {
        violations.push('PHI access requires valid session');
        riskLevel = 'high';
        blockRequest = true;
      }
    }

    // Check for proper audit trail requirements
    if (context.phiLevel !== PHILevel.NONE && !this.config.enableAuditLogging) {
      violations.push('PHI access requires audit logging to be enabled');
      riskLevel = 'high';
      blockRequest = true;
    }

    return {
      compliant: violations.length === 0,
      violations,
      riskLevel,
      blockRequest
    };
  }

  /**
   * Perform PHI-specific security checks
   */
  private async performPHISecurityChecks(context: SecurityContext): Promise<{
    allowed: boolean;
    reason?: DenialReason;
  }> {
    // Additional PHI security checks beyond basic authorization.
    //
    // The former excessive-PHI-access check was a stub that always read zero
    // and so never fired; it is deleted rather than kept as a control that
    // looks active. Volume abuse is bounded by the RateLimiter, which keys on
    // the connection.

    // Off-hours access: flagged for review, never blocked.
    const now = new Date();
    const hour = SecurityMiddleware.hourInZone(now, this.offHoursTimeZone);
    if (hour < 6 || hour > 22) { // Outside normal business hours
      if (context.phiLevel === PHILevel.IDENTIFIABLE) {
        await this.auditFlaggedAllowed('off_hours_phi_access', context, {
          accessTime: now.toISOString(),
          hour
        });
      }
    }

    return { allowed: true };
  }

  /**
   * Hour of day (0-23) at `date` in the given IANA time zone. Never reads the
   * host's local zone, so the result does not depend on where the process runs.
   */
  private static hourInZone(date: Date, timeZone: string): number {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone,
      hour: 'numeric',
      hourCycle: 'h23'
    }).formatToParts(date);
    const hour = Number(parts.find((p) => p.type === 'hour')?.value);
    return Number.isInteger(hour) ? hour % 24 : date.getUTCHours();
  }

  /**
   * Record a request that was FLAGGED but ALLOWED: success is true (the request
   * succeeded) and `flag` names why a reviewer should look at it.
   */
  private async auditFlaggedAllowed(
    flag: string,
    context: SecurityContext,
    additionalData?: Record<string, unknown>
  ): Promise<void> {
    if (!this.config.enableAuditLogging) return;

    await this.auditLogger.log({
      operation: `security.${flag}`,
      success: true,
      userId: context.userId,
      metadata: {
        sessionId: context.sessionId,
        operation: context.operation,
        resourceType: context.resourceType,
        phiLevel: context.phiLevel,
        ipAddress: context.ipAddress,
        userAgent: context.userAgent,
        timestamp: new Date().toISOString(),
        ...additionalData,
        flag
      }
    });
  }

  /**
   * Audit security events
   */
  private async auditSecurityEvent(
    event: string,
    context: SecurityContext,
    additionalData?: Record<string, unknown>
  ): Promise<void> {
    if (!this.config.enableAuditLogging) return;

    await this.auditLogger.log({
      operation: `security.${event}`,
      success: event.includes('passed') || event.includes('granted'),
      userId: context.userId,
      metadata: {
        sessionId: context.sessionId,
        operation: context.operation,
        resourceType: context.resourceType,
        phiLevel: context.phiLevel,
        ipAddress: context.ipAddress,
        userAgent: context.userAgent,
        timestamp: new Date().toISOString(),
        ...additionalData
      }
    });
  }

  /**
   * Record a REFUSAL.
   *
   * Every `allowed: false` return from processRequest goes through here, for two
   * reasons. Completeness: the callers of this middleware return the moment
   * `allowed` is false, so a refusal not recorded here is not recorded anywhere
   * -- denied Patient reads previously produced no audit record at all.
   * Uniformity: one function decides what a refusal record contains, so a new
   * deny branch cannot invent its own shape and quietly include the request it
   * refused.
   *
   * The request payload is never available here. The only request-derived
   * value is `context.resourceId`, handed to AuditLogger as a top-level
   * `resourceId`, which hashes it. That is deliberate: a refusal the reviewer
   * cannot tie to a record is close to useless, and a refusal that quotes the
   * record is the leak this lane exists to close. The hash gives correlation
   * without content.
   */
  private async auditSecurityDenial(
    event: string,
    context: SecurityContext,
    additionalData?: Record<string, unknown>
  ): Promise<void> {
    if (!this.config.enableAuditLogging) return;

    await this.auditLogger.log({
      operation: `security.${event}`,
      success: false,
      userId: context.userId,
      resourceType: context.resourceType,
      resourceId: context.resourceId,
      metadata: {
        sessionId: context.sessionId,
        operation: context.operation,
        resourceType: context.resourceType,
        phiLevel: context.phiLevel,
        ipAddress: context.ipAddress,
        userAgent: context.userAgent,
        accessDenied: true,
        timestamp: new Date().toISOString(),
        ...additionalData
      }
    });
  }

  /**
   * Get security middleware statistics
   */
  public getStats(): {
    rateLimiting: RateLimitStats;
    totalRequestsProcessed: number;
    securityViolationsDetected: number;
  } {
    return {
      rateLimiting: this.rateLimiter.getStats(),
      totalRequestsProcessed: 0, // TODO: Implement counter
      securityViolationsDetected: 0 // TODO: Implement counter
    };
  }

  /**
   * Update security configuration
   */
  public updateConfig(updates: Partial<SecurityMiddlewareConfig>): void {
    this.config = { ...this.config, ...updates };
  }

  /**
   * Reset security state (for testing or maintenance)
   */
  public reset(): void {
    this.rateLimiter.resetAll();
  }
}
