import {
  PHILevel,
  PHIClassificationResult,
  AuthorizationResult,
  MaskingRule,
  User,
  PHIProtectionConfig,
  PHIProtectionError,
  AuditMetadata
} from '../types/phi-types.js';
import { PHIClassifier } from './phi-classifier.js';
import { PHIMaskingEngine } from './phi-masking-engine.js';
import { AuditLogger } from './audit-logger.js';
import type { JsonObject } from './json-types.js';

/* ==========================================================================
 * Structural masking invariant
 * --------------------------------------------------------------------------
 * INVARIANT: an authorization result that says `allowed: true` for a resource
 * of ANY level (NONE included) MUST carry `requiresMasking: true` and a
 * NON-EMPTY `maskingRules` array, unless it is the audited
 * `protection-disabled` bypass.
 *
 * This is enforced in three layers, strongest first:
 *
 *   1. TYPE       - `PHIAccessDecision` has no variant that can express
 *                   "allow, no masking" for a classified resource. The only
 *                   unmasked allow is `allow-bypass` (the enumerated, audited
 *                   protection-disabled route). `allow-masked` carries a
 *                   non-empty TUPLE type, so `[]` is a compile error.
 *   2. REFINEMENT - rule arrays arriving from the classifier have a length the
 *                   compiler cannot know. `allowMaskedOrDeny()` is the only
 *                   way to narrow one into the tuple type, and it returns a
 *                   DENY decision when the array is empty. Fail closed.
 *   3. RUNTIME    - `assertMaskingInvariant()` re-checks the finished
 *                   `AuthorizationResult` on every exit from
 *                   `authorizeResourceAccess`, so a future hand-written object
 *                   literal that sidesteps the constructors still throws
 *                   rather than leaking.
 *
 * There is no layer 4 ("a comment asking the next author to be careful").
 * ========================================================================== */

/** Sensitivity ordering. Higher rank = more sensitive. */
export const PHI_SENSITIVITY_RANK: Readonly<Record<PHILevel, number>> = {
  [PHILevel.NONE]: 0,
  [PHILevel.MINIMAL]: 1,
  [PHILevel.IDENTIFIABLE]: 2,
  [PHILevel.RESTRICTED]: 3
};

/**
 * True when a PHI level may never be returned unmasked.
 * An unrecognised level is treated as maximally sensitive (fail closed).
 */
export function requiresMandatoryMasking(phiLevel: PHILevel): boolean {
  // Every level, NONE included. A NONE-type resource can still carry free
  // text, identifiers, attachments or contained resources, so the structural
  // masking passes run for every allowed resource. An unrecognised level is
  // therefore also `true`.
  void phiLevel;
  return true;
}

/** A masking rule list the type system knows is non-empty. */
export type NonEmptyMaskingRules = readonly [MaskingRule, ...MaskingRule[]];

export function isNonEmptyMaskingRules(
  rules: readonly MaskingRule[] | undefined | null
): rules is NonEmptyMaskingRules {
  return Array.isArray(rules) && rules.length > 0;
}

/** The engine's own mode vocabulary (distinct from PhiGuardConfig.mode). */
export type EngineMode = 'strict' | 'permissive' | 'audit-only';

export const ENGINE_MODES: readonly EngineMode[] = ['strict', 'permissive', 'audit-only'];

/**
 * Parse a configured mode string. Returns null for anything unrecognised so
 * that callers must handle it - there is no "default to permissive".
 */
export function resolveEngineMode(raw: unknown): EngineMode | null {
  switch (raw) {
    case 'strict':
      return 'strict';
    case 'permissive':
      return 'permissive';
    case 'audit-only':
      return 'audit-only';
    default:
      return null;
  }
}

/** The one enumerated route that may return PHI unmasked. It is audited. */
export type AccessBypass = 'protection-disabled';

export type PHIAccessDecision =
  | {
      readonly kind: 'deny';
      readonly reason: string;
      readonly message: string;
    }
  | {
      readonly kind: 'allow-masked';
      readonly maskingRules: NonEmptyMaskingRules;
    }
  | {
      readonly kind: 'allow-bypass';
      readonly bypass: AccessBypass;
      readonly reason: string;
    };

export function denyAccess(reason: string, message: string): PHIAccessDecision {
  return { kind: 'deny', reason, message };
}

/**
 * Refinement boundary. Rules of unknown length go in; either a provably
 * non-empty allow-decision or a deny comes out. Never an unmasked allow.
 */
export function allowMaskedOrDeny(
  rules: readonly MaskingRule[] | undefined | null,
  phiLevel: PHILevel
): PHIAccessDecision {
  if (!isNonEmptyMaskingRules(rules)) {
    return denyAccess(
      'MASKING_RULES_UNAVAILABLE',
      `Access to a ${phiLevel} resource requires masking, but no masking rules were produced for it`
    );
  }
  return { kind: 'allow-masked', maskingRules: rules };
}

export function allowBypass(bypass: AccessBypass, reason: string): PHIAccessDecision {
  return { kind: 'allow-bypass', bypass, reason };
}

/** Project a decision onto the wire type consumed by PhiGuard. */
export function decisionToAuthorizationResult(
  decision: PHIAccessDecision,
  auditMetadata: AuditMetadata
): AuthorizationResult {
  switch (decision.kind) {
    case 'deny':
      auditMetadata.accessGranted = false;
      return {
        allowed: false,
        reason: decision.reason,
        message: decision.message,
        auditMetadata
      };

    case 'allow-masked':
      auditMetadata.accessGranted = true;
      return {
        allowed: true,
        requiresMasking: true,
        maskingRules: [...decision.maskingRules],
        auditMetadata
      };

    case 'allow-bypass':
      auditMetadata.accessGranted = true;
      auditMetadata.phiMaskingBypass = decision.bypass;
      return { allowed: true, reason: decision.reason, auditMetadata };

    default: {
      // Exhaustiveness: a new variant added without a case is a compile error.
      const unreachable: never = decision;
      return {
        allowed: false,
        reason: 'UNKNOWN_DECISION_KIND',
        message: `Unrecognised authorization decision: ${JSON.stringify(unreachable)}`,
        auditMetadata
      };
    }
  }
}

/**
 * Runtime backstop for layer 3. Throws rather than returning, so a violation
 * surfaces as a denied request (PhiGuard catches and reports unauthorized)
 * instead of a silently unmasked resource.
 */
export function assertMaskingInvariant(
  result: AuthorizationResult,
  phiLevel: PHILevel,
  decision?: PHIAccessDecision
): void {
  if (!result.allowed) {
    return;
  }
  if (!requiresMandatoryMasking(phiLevel)) {
    return;
  }
  if (decision?.kind === 'allow-bypass') {
    return;
  }
  if (result.requiresMasking === true && isNonEmptyMaskingRules(result.maskingRules)) {
    return;
  }
  throw new PHIProtectionError(
    'PHI masking invariant violated: an allow-decision for a ' +
      `${phiLevel} resource carried no masking rules. Refusing to return it.`,
    phiLevel,
    result.auditMetadata?.resourceType ?? 'unknown',
    result.auditMetadata?.operation ?? 'unknown'
  );
}

/**
 * PHI Authorization Engine
 * Core component that enforces PHI protection policies and access controls
 */
export class PHIAuthorizationEngine {
  private phiClassifier: PHIClassifier;
  private maskingEngine: PHIMaskingEngine;
  private auditLogger: AuditLogger;
  private config: PHIProtectionConfig;

  constructor(
    config: PHIProtectionConfig,
    auditLogger: AuditLogger
  ) {
    this.config = config;
    this.phiClassifier = new PHIClassifier();
    this.maskingEngine = new PHIMaskingEngine();

    // ----------------------------------------------------------------------
    // The classifier seam (integration wiring; review finding 5).
    //
    // PHIMaskingEngine recurses into contained[] and Bundle.entry[].resource
    // and needs rules for each nested resource's OWN resourceType. It ships
    // DefaultNestedMaskingRuleResolver, which reads the shared
    // resource policy (`levelOf`) and DEFAULT_MASKING_RULES tables directly. That is a
    // FLOOR, not the real verdict: it sees only the declared base level and
    // misses everything classifyResource() derives at runtime -- the
    // MINIMAL -> IDENTIFIABLE upgrade on a direct identifier, the narrative
    // policy rules, the attachment rules, and the resource-specific switch.
    //
    // This is the only construction site that owns both objects, so it is
    // where the seam gets closed. classifyResource() is the classifier's
    // public rule-selection API: requiredMasking is exactly the rule set
    // the outer resource would receive, computed from the full analysis.
    //
    // Fail closed: if classification throws on a malformed nested resource,
    // fall back to the conservative default rather than returning no rules.
    // ----------------------------------------------------------------------
    const classifier = this.phiClassifier;
    this.maskingEngine.setRuleResolver({
      getRulesFor(resource: JsonObject | null | undefined): MaskingRule[] {
        try {
          const rules = classifier.classifyResource(resource).requiredMasking;
          return Array.isArray(rules) && rules.length > 0
            ? rules
            : classifier.getRestrictedMaskingRules();
        } catch {
          // Rule selection failed (e.g. a nested resource with no
          // resourceType). Apply the RESTRICTED rule set, never a weaker
          // type-table floor. The error is dropped: it may quote PHI.
          return classifier.getRestrictedMaskingRules();
        }
      }
    });
    this.auditLogger = auditLogger;
  }

  /**
   * Main authorization check for resource access
   */
  public async authorizeResourceAccess(
    user: User | undefined,
    input: unknown,
    operation: string,
    sessionId: string = 'unknown'
  ): Promise<AuthorizationResult> {
    const resource = input as JsonObject;
    const startTime = Date.now();

    try {
      // Classify the resource
      const classification = this.phiClassifier.classifyResource(resource);

      // Create audit metadata
      const auditMetadata: AuditMetadata = {
        timestamp: new Date(),
        userId: user?.id,
        sessionId,
        resourceType: resource.resourceType as string,
        resourceId: resource.id as string | undefined,
        operation,
        phiLevel: classification.phiLevel,
        accessGranted: false // Will be updated based on decision
      };

      const decision = this.decide(user, resource, classification);
      const authResult = decisionToAuthorizationResult(decision, auditMetadata);

      // Layer 3: nothing leaves this method without satisfying the invariant.
      assertMaskingInvariant(authResult, classification.phiLevel, decision);

      await this.auditLogger.log({
        operation: `phi_authorization_${operation}`,
        success: authResult.allowed,
        duration: Date.now() - startTime,
        metadata: auditMetadata,
        error: authResult.allowed ? undefined : authResult.reason
      });

      return authResult;

    } catch (error) {
      // LEAK 2. This logged `error.message` verbatim, one layer ABOVE the
      // masking-failure recorder that already gets this right. Forcing a throw
      // whose message carried PHI produced
      //   {"operation":"phi_authorization_read","success":false,
      //    "error":"boom for patient <name> MRN <id>"}
      // immediately before the clean `phi.masking_failure` record -- the
      // correct record and the leak sitting next to each other in one stream.
      //
      // An error message is written by whoever threw it, and in a PHI pipeline
      // that is routinely a layer holding the resource. The message is
      // therefore never logged; only its class is. logMaskingFailure is the
      // pattern being followed here -- it refuses to accept the error object at
      // all, for exactly this reason.
      await this.auditLogger.log({
        operation: `phi_authorization_${operation}`,
        success: false,
        duration: Date.now() - startTime,
        error: AuditLogger.errorClass(error)
      });

      throw error;
    }
  }

  /**
   * Single decision funnel. Every route to an allow passes through here, and
   * every route produces a PHIAccessDecision - never a bare object literal.
   */
  private decide(
    user: User | undefined,
    resource: JsonObject,
    classification: PHIClassificationResult
  ): PHIAccessDecision {
    // Bypass 1: PHI protection globally disabled by configuration.
    if (!this.config.enabled) {
      return allowBypass('protection-disabled', 'PHI_PROTECTION_DISABLED');
    }

    return this.applyPHIProtectionRules(user, classification);
  }

  /**
   * Apply PHI protection rules based on classification
   */
  private applyPHIProtectionRules(
    user: User | undefined,
    classification: PHIClassificationResult
  ): PHIAccessDecision {

    // A configuration whose mode cannot be interpreted has no defined security
    // posture. Deny everything except genuinely non-PHI resources, rather than
    // falling through to whichever branch happens to come next.
    if (classification.phiLevel !== PHILevel.NONE && resolveEngineMode(this.config.mode) === null) {
      return denyAccess(
        'UNRECOGNISED_PHI_MODE',
        `Unrecognised PHI protection mode "${String(this.config.mode)}"; ` +
          `expected one of: ${ENGINE_MODES.join(' | ')}`
      );
    }

    switch (classification.phiLevel) {
      case PHILevel.NONE:
        // Allowed for everyone, but NOT unmasked: a NONE-type resource can
        // still carry free text, identifiers or attachments, so the structural
        // masking passes always run. Empty rules => deny (fail closed).
        return allowMaskedOrDeny(classification.requiredMasking, PHILevel.NONE);

      case PHILevel.MINIMAL:
        // Allow with masking for minimal PHI
        return allowMaskedOrDeny(classification.requiredMasking, PHILevel.MINIMAL);

      case PHILevel.IDENTIFIABLE:
        return this.handleIdentifiableResource(user, classification);

      case PHILevel.RESTRICTED:
        return this.handleRestrictedResource(user, classification);

      default: {
        // Exhaustiveness check plus fail-closed runtime behaviour for a value
        // that is not a member of the enum at all.
        const unreachable: never = classification.phiLevel;
        return denyAccess(
          'UNKNOWN_PHI_LEVEL',
          `Unknown PHI level: ${String(unreachable)}`
        );
      }
    }
  }

  /**
   * Handle access to patient-identifiable resources.
   *
   * Every allow returned here is an `allow-masked` decision. There is no
   * branch that can return an unmasked allow for an IDENTIFIABLE resource -
   * the return type makes it unrepresentable.
   */
  private handleIdentifiableResource(
    user: User | undefined,
    classification: PHIClassificationResult
  ): PHIAccessDecision {

    const mode = resolveEngineMode(this.config.mode);

    // Unrecognised mode => deny. Never "fall through to allow".
    if (mode === null) {
      return denyAccess(
        'UNRECOGNISED_PHI_MODE',
        `Unrecognised PHI protection mode "${String(this.config.mode)}"; ` +
          `expected one of: ${ENGINE_MODES.join(' | ')}`
      );
    }

    switch (mode) {
      case 'strict':
        // Strict blocks anyone without patient-level access, and masks
        // everyone else. It no longer returns raw PHI to privileged users.
        if (!this.hasPatientLevelAccess(user)) {
          return denyAccess(
            'PHI_PROTECTION_ENABLED',
            'Access to patient-identifiable resources blocked in PHI protection mode'
          );
        }
        return allowMaskedOrDeny(classification.requiredMasking, PHILevel.IDENTIFIABLE);

      case 'permissive':
        // Permissive does not gate on permissions, but still masks.
        return allowMaskedOrDeny(classification.requiredMasking, PHILevel.IDENTIFIABLE);

      case 'audit-only':
        // "Audit only" means "do not block", not "return PHI in the clear".
        return allowMaskedOrDeny(classification.requiredMasking, PHILevel.IDENTIFIABLE);

      default: {
        const unreachable: never = mode;
        return denyAccess(
          'UNRECOGNISED_PHI_MODE',
          `Unrecognised PHI protection mode: ${String(unreachable)}`
        );
      }
    }
  }

  /**
   * Handle access to restricted resources
   */
  private handleRestrictedResource(
    user: User | undefined,
    classification: PHIClassificationResult
  ): PHIAccessDecision {

    // Always require special permissions for restricted resources
    if (!this.hasRestrictedAccess(user)) {
      return denyAccess(
        'RESTRICTED_RESOURCE',
        'Special permissions required for restricted resources'
      );
    }

    return allowMaskedOrDeny(classification.requiredMasking, PHILevel.RESTRICTED);
  }

  /**
   * Check if user has patient-level access permissions.
   *
   * The gate (tools/security-gate.ts) is the ONLY authorization authority; the
   * only grant names it issues are `patient:read` and `restricted:read`
   * (identity.ts SCOPE_GRANTS). This engine decides what to mask, so it
   * recognises exactly those names. Roles, a per-user PHI level and wildcard
   * permissions were independent grant routes and are gone (task 16.1, F4).
   */
  private hasPatientLevelAccess(user: User | undefined): boolean {
    if (!user) return false;

    return user.permissions.includes('patient:read');
  }

  /**
   * Check if user has restricted resource access (see hasPatientLevelAccess).
   */
  private hasRestrictedAccess(user: User | undefined): boolean {
    if (!user) return false;

    return user.permissions.includes('restricted:read');
  }
  /**
   * Apply masking to resource based on authorization result.
   *
   * Previously this silently returned the raw resource whenever
   * `maskingRules` was missing. It now fails closed: if masking was demanded
   * the rules must exist, or nothing is returned at all.
   */
  public applyMasking<T>(resource: T, authResult: AuthorizationResult): T {
    if (!authResult.requiresMasking) {
      return resource;
    }

    const rules = authResult.maskingRules;
    if (!isNonEmptyMaskingRules(rules)) {
      throw new PHIProtectionError(
        'Masking was required but no masking rules were supplied; ' +
          'refusing to return the resource unmasked',
        authResult.auditMetadata?.phiLevel ?? PHILevel.RESTRICTED,
        authResult.auditMetadata?.resourceType ?? 'unknown',
        authResult.auditMetadata?.operation ?? 'unknown'
      );
    }

    return this.maskingEngine.applyMasking(resource, [...rules]);
  }

  /**
   * Update PHI protection configuration
   */
  public updateConfig(newConfig: Partial<PHIProtectionConfig>): void {
    this.config = { ...this.config, ...newConfig };
  }

  /**
   * Get current PHI protection status
   */
  public getStatus(): {
    enabled: boolean;
    mode: string;
    modeRecognised: boolean;
    classificationCacheSize: number;
  } {
    return {
      enabled: this.config.enabled,
      mode: this.config.mode,
      modeRecognised: resolveEngineMode(this.config.mode) !== null,
      classificationCacheSize: this.phiClassifier.getCacheStats().size
    };
  }

  /**
   * Clear all caches and reset state
   */
  public reset(): void {
    this.phiClassifier.clearCache();
    this.maskingEngine.clearCache();
  }

  /**
   * Release cached state. The engine owns no timers. Safe to call more than once.
   */
  public dispose(): void {
    this.reset();
  }
}