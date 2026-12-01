import { PHILevel } from './phi-types.js';
import { R4_RESOURCES } from './r4-resources.js';

/**
 * Resource policy: the ONE module that turns a resource type name into a PHI
 * level, a write decision or a read grant (task 16.1, finding F3).
 *
 * It is the only reader of the per-type matrix below and of the raw
 * `R4_RESOURCES` registry for level and write decisions. Every other module
 * asks `levelOf`, `isWritable` or `requiredReadGrant`; a structural test fails
 * when anything else imports the matrix or the raw registry.
 *
 * Why it lives here and not in r4-resources.ts: the registry cannot import
 * `PHILevel` from phi-types.ts without a cycle, and phi-types.ts used to import
 * the registry to build the matrix. The matrix now lives with the policy;
 * phi-types.ts keeps only the enum, interfaces and rule tables and imports
 * nothing from this directory.
 *
 * FAIL CLOSED. A name that is not an R4 resource type (including every
 * non-string value and prototype names such as `constructor`, `__proto__` and
 * `toString`) is RESTRICTED, never "no level". All three functions use an
 * own-property check on a null-prototype object, never `in` or a truthy
 * lookup.
 *
 * Levels are DERIVED, not hand-written: every FHIR R4 resource type and its
 * level come from `R4_RESOURCES` (146 types; category policy, with a one-line
 * reason on every deliberate deviation). Level changes versus the previous
 * 49-entry hand-written matrix:
 *   - Media: RESTRICTED -> IDENTIFIABLE (patient-linked clinical media; its
 *     content.data / content.url are removed by GLOBAL_ATTACHMENT_MASKING_RULES).
 *   - Every other previously listed type keeps its level.
 *   - The R4 types that were absent (and therefore defaulted to RESTRICTED) are
 *     classified explicitly by category; see r4-resources.ts.
 *
 * Bundle (RESTRICTED, unchanged). It is a CONTAINER with no PHI of its own;
 * everything identifying lives in `entry[].resource`. RESTRICTED makes the
 * `{ field: '*' }` rule strip `entry` wholesale before
 * PHIMaskingEngine.maskNested()'s per-entry recursion can matter. That
 * recursion is unreachable through PhiGuard: fhir-tools.ts (searchResources)
 * de-structures the search Bundle itself and submits one `entry.resource` at a
 * time, so no production caller hands PhiGuard a Bundle. Reclassifying Bundle
 * as IDENTIFIABLE would restore NO functionality while relaxing the fail-closed
 * default for Bundles that arrive by other routes ($everything, transaction
 * responses, a Bundle nested in contained[]). The recursion is NOT deleted: it
 * still runs for `contained[]` and is correct the moment this level changes.
 * Parameters is treated the same way for the same reason.
 */

/** Read grant a Principal must hold for a type; `restricted:read` is on top of `patient:read`. */
export type ReadGrant = 'patient:read' | 'restricted:read';

const hasOwn = (target: object, key: string): boolean => Object.prototype.hasOwnProperty.call(target, key);

/** Null-prototype and frozen, so `LEVEL_BY_TYPE['constructor']` is undefined. */
const LEVEL_BY_TYPE: Readonly<Record<string, PHILevel>> = Object.freeze(
  Object.assign(
    Object.create(null) as Record<string, PHILevel>,
    Object.fromEntries(Object.entries(R4_RESOURCES).map(([type, info]) => [type, info.phiLevel as PHILevel]))
  )
);

/** PHI level of a resource type. RESTRICTED for anything that is not an R4 type name. */
export function levelOf(type: unknown): PHILevel {
  return typeof type === 'string' && hasOwn(LEVEL_BY_TYPE, type) ? LEVEL_BY_TYPE[type] : PHILevel.RESTRICTED;
}

/** True only for the 20 types fhir.create / fhir.update may target. */
export function isWritable(type: unknown): boolean {
  return typeof type === 'string' && hasOwn(R4_RESOURCES, type) && R4_RESOURCES[type].writable === true;
}

/**
 * Grant a read or search of this type needs. RESTRICTED-tier and unknown types
 * need `restricted:read` (which the gate also requires on top of
 * `patient:read`); every other type needs `patient:read`.
 *
 * Narrower than the design's `'patient:read' | 'restricted:read' | 'none'`:
 * today no read of any type needs no grant at all, and this function reproduces
 * that mapping exactly (pinned by resource-policy-characterization.test.ts).
 */
export function requiredReadGrant(type: unknown): ReadGrant {
  return levelOf(type) === PHILevel.RESTRICTED ? 'restricted:read' : 'patient:read';
}
