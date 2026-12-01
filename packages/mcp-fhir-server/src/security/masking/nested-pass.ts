import type { JsonObject } from '../json-types.js';
import { applyOwnRules } from './rule-application.js';
import { resolveNestedRules } from './rule-resolution.js';
import type { MaskingContext } from './types.js';

/**
 * Nested-resource pass.
 *
 * Recurse into `contained[]` and `Bundle.entry[].resource`, masking each
 * nested resource with rules chosen from its own resourceType.
 *
 * Depth is capped and already-visited nodes are detected; in both cases the
 * nested resource is replaced by a bare `{ resourceType }` stub rather than
 * passed through, so malicious or malformed nesting fails closed.
 */
export function maskNested(
  resource: JsonObject,
  depth: number,
  seen: Set<unknown>,
  ctx: MaskingContext
): void {
  if (!resource || typeof resource !== 'object') {
    return;
  }

  if (Array.isArray(resource.contained)) {
    resource.contained = resource.contained.map((child: unknown) =>
      maskNestedResource(child, depth + 1, seen, ctx)
    );
  }

  // REACHABILITY (recorded at lane F, do not delete this branch):
  // `Bundle` is RESTRICTED in the resource policy (`levelOf`), so when a Bundle is masked
  // as the OUTER resource this recursion runs and its result is then thrown
  // away by the `{ field: '*' }` wildcard in applyOwnRules. That is the
  // deliberate choice documented on the matrix entry -- fhir-tools.ts never
  // submits a Bundle to PhiGuard in the first place, so making it reachable
  // buys nothing and costs the fail-closed default.
  //
  // The branch stays because it is NOT dead: it is the correct behaviour the
  // moment Bundle is reclassified, and it already fires today for any nested
  // resource inside contained[] that carries an `entry` array of its own.
  if (Array.isArray(resource.entry)) {
    resource.entry = resource.entry.map((rawEntry: unknown) => {
      if (!rawEntry || typeof rawEntry !== 'object') {
        return rawEntry;
      }
      const entry = rawEntry as JsonObject;
      if (!entry.resource || typeof (entry.resource as JsonObject).resourceType !== 'string') {
        // Not a Bundle-style entry (e.g. List.entry holds a Reference).
        return entry;
      }
      return {
        ...entry,
        resource: maskNestedResource(entry.resource, depth + 1, seen, ctx)
      };
    });
  }
}

function maskNestedResource(
  rawChild: unknown,
  depth: number,
  seen: Set<unknown>,
  ctx: MaskingContext
): unknown {
  if (!rawChild || typeof rawChild !== 'object') {
    return rawChild;
  }
  const child = rawChild as JsonObject;

  if (depth > ctx.maxNestingDepth || seen.has(child)) {
    return redactedStub(child);
  }

  seen.add(child);
  try {
    maskNested(child, depth, seen, ctx);
    applyOwnRules(child, resolveNestedRules(ctx.ruleResolver, child), ctx.pseudonyms);
    return child;
  } finally {
    seen.delete(child);
  }
}

/**
 * A nested resource we refuse to descend into is reduced to its type. Never
 * return it untouched - that is precisely the finding-5 bug.
 */
function redactedStub(child: JsonObject): JsonObject {
  const stub: JsonObject = {};
  if (typeof child.resourceType === 'string') {
    stub.resourceType = child.resourceType;
  }
  return stub;
}
