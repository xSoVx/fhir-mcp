/**
 * Typed denial reasons (task 16.5, design finding F10).
 *
 * Every refusal in the pipeline carries ONE of these codes. The code goes into
 * the audit record. The client never sees the code: it sees the one fixed text
 * its class maps to, from the single table below. Nothing here accepts or
 * returns request content, a counter, a retry-after value or a key, so a
 * client reply cannot echo any of them.
 *
 * This module imports nothing, so the rate limiter, the middleware, the gate
 * and the reply hooks can all use it without a cycle.
 */

export const DENIAL_REASONS = [
  // Gate: request shape and identity
  'no_connection_id',
  'unknown_tool',
  'no_principal',
  'permission_denied',
  'restricted_permission_denied',
  'audit_disabled',
  // Gate: argument validation (client text: Invalid arguments)
  'invalid_arguments',
  'resource_type_missing',
  'resource_type_mismatch',
  'resource_type_not_allowed',
  // Rate limiter and middleware
  'rate_limited',
  'suspicious_activity',
  'ip_blocked',
  'compliance_violation',
  'security_check_failed',
  // Masking stage: the PHI guard withheld the resource
  'phi_denied',
  // Unexpected failure inside the gate
  'gate_error'
] as const;

export type DenialReason = (typeof DENIAL_REASONS)[number];

/** The subset a rate limiter can return. Audit-only distinctions; see `DENIAL_CLASS`. */
export type RateLimitDenialReason = Extract<DenialReason, 'rate_limited' | 'suspicious_activity' | 'ip_blocked'>;

export type DenialClass = 'access' | 'invalid' | 'rate_limit';

/**
 * Reason -> client message class. `Record<DenialReason, ...>` makes the table
 * exhaustive at compile time: adding a reason without a class does not build.
 */
export const DENIAL_CLASS: Readonly<Record<DenialReason, DenialClass>> = {
  no_connection_id: 'access',
  unknown_tool: 'access',
  no_principal: 'access',
  permission_denied: 'access',
  restricted_permission_denied: 'access',
  audit_disabled: 'access',
  invalid_arguments: 'invalid',
  resource_type_missing: 'invalid',
  resource_type_mismatch: 'invalid',
  resource_type_not_allowed: 'invalid',
  // The two throttling reasons share the rate-limit text. `suspicious_activity`
  // (the burst heuristic) stays a separate code for the audit record only.
  rate_limited: 'rate_limit',
  suspicious_activity: 'rate_limit',
  // A manual IP block has no retry promise, so it does not say "retry later".
  ip_blocked: 'access',
  compliance_violation: 'access',
  security_check_failed: 'access',
  phi_denied: 'access',
  gate_error: 'access'
};

export const ACCESS_DENIED_MESSAGE = 'Access denied';
export const INVALID_ARGUMENTS_MESSAGE = 'Invalid arguments';
export const RATE_LIMIT_MESSAGE = 'Rate limit exceeded, retry later';

/** Class -> the one fixed client text. */
export const CLIENT_MESSAGE: Readonly<Record<DenialClass, string>> = {
  access: ACCESS_DENIED_MESSAGE,
  invalid: INVALID_ARGUMENTS_MESSAGE,
  rate_limit: RATE_LIMIT_MESSAGE
};

/** Compile-time exhaustiveness helper: a `switch` whose default calls this fails to build on a missed member. */
export function assertNever(value: never): never {
  throw new Error(`Unhandled denial member: ${String(value)}`);
}

/**
 * The fixed client text for a denial.
 *
 * `admitted` states whether the caller already passed identity and permission.
 * The throttle text is only ever shown to an admitted caller: an anonymous or
 * unauthorized caller who trips a limit still gets `Access denied`, so a
 * throttle cannot be used to probe which grants exist. The parameter is
 * required on purpose, so no call site can forget it.
 */
export function clientMessageFor(reason: DenialReason, admitted: boolean): string {
  const cls = DENIAL_CLASS[reason];
  if (cls === 'rate_limit' && !admitted) return CLIENT_MESSAGE.access;
  return CLIENT_MESSAGE[cls];
}
