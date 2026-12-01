import { DEFAULT_MASKING_RULES, MaskingRule, PHILevel } from '../../types/phi-types.js';
import { levelOf } from '../../types/resource-policy.js';
import type { JsonObject } from '../json-types.js';
import type { NestedMaskingRuleResolver } from './types.js';

/**
 * Default resolver.
 *
 * Mirrors `PHIClassifier`'s own base-level selection exactly -
 * `levelOf(resourceType)` - then takes the
 * corresponding entry from the shared `DEFAULT_MASKING_RULES` table. Both are
 * imported constants, so this stays in step with the classifier without
 * depending on it.
 *
 * Unknown or malformed nested resources fall through to RESTRICTED: fail
 * closed, never fail open.
 */
export class DefaultNestedMaskingRuleResolver implements NestedMaskingRuleResolver {
  public getRulesFor(resource: JsonObject | null | undefined): MaskingRule[] {
    const resourceType = resource?.resourceType;

    if (typeof resourceType !== 'string' || resourceType.length === 0) {
      return [...DEFAULT_MASKING_RULES[PHILevel.RESTRICTED]];
    }

    const level = levelOf(resourceType);
    return [...DEFAULT_MASKING_RULES[level]];
  }
}

/**
 * Rules for a nested resource, from the injected resolver, failing closed.
 */
export function resolveNestedRules(
  resolver: NestedMaskingRuleResolver,
  child: JsonObject
): MaskingRule[] {
  try {
    const rules = resolver.getRulesFor(child);
    if (Array.isArray(rules) && rules.length > 0) {
      return rules;
    }
    // An empty rule set for a nested resource is treated as a resolver
    // failure, not as "nothing to mask".
    return [...DEFAULT_MASKING_RULES[PHILevel.RESTRICTED]];
  } catch {
    // Never let a resolver error become an unmasked nested resource. The
    // error object is deliberately dropped - it may quote PHI.
    return [...DEFAULT_MASKING_RULES[PHILevel.RESTRICTED]];
  }
}
