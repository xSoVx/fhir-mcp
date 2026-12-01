import type { z } from 'zod';

/**
 * Audit reason codes that a schema refinement can attach to a failed parse.
 *
 * The schemas (`schemas.ts`) are the one argument validator and carry the write
 * rules. A refinement that fails one of the write rules tags its issue with one
 * of these codes (`params.reason`), and the gate turns the failed parse into the
 * matching audit reason. The client reply is the same fixed "Invalid arguments"
 * for all of them; the code only distinguishes the audit record.
 *
 * This module holds no schema and no rule; the gate imports it so it never has
 * to import a schema itself.
 */
export const WRITE_DENIAL_REASONS = [
  'resource_type_missing',
  'resource_type_mismatch',
  'resource_type_not_allowed'
] as const;
export type WriteDenialReason = (typeof WRITE_DENIAL_REASONS)[number];

/**
 * The audit reason for a failed parse: the highest-priority write-denial code
 * any refinement attached (missing > mismatch > not allowed), else the generic
 * `invalid_arguments`. Reads only the codes, never a message or a value.
 */
export function denialReasonFor(error: z.ZodError): 'invalid_arguments' | WriteDenialReason {
  const found = new Set<string>();
  for (const issue of error.issues) {
    const reason = (issue as { params?: { reason?: unknown } }).params?.reason;
    if (typeof reason === 'string') found.add(reason);
  }
  return WRITE_DENIAL_REASONS.find((r) => found.has(r)) ?? 'invalid_arguments';
}
