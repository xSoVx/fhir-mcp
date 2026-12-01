import { FhirBundle, FhirResource } from '../types/fhir.js';
import { requiredReadGrant } from '../types/resource-policy.js';
import type { ExpandProjection } from './terminology-tools.js';
import type { FinalizeContext, Finalized, GatePermission, PrincipalSummary } from './tool-types.js';
import type {
  FhirReadInput,
  FhirSearchInput,
  FhirCreateInput,
  FhirUpdateInput,
  TerminologyExpandInput,
  TerminologyLookupInput,
  TerminologyTranslateInput
} from './schemas.js';

/**
 * Per-tool reply shaping and masking hooks (task 16.4, pipeline stages 10 and
 * 11 input). The registry declares one hook per tool; the runner calls it with
 * the executor's UNMASKED data and a masking facility bound to the request's
 * principal. A hook returns the reply text and the audit fields; it never
 * writes an audit record itself and never sees the guard or the logger.
 *
 * The reply shapes are the contract clients already see: search keeps the M-11
 * metadata rules (no upstream `next`, `total` only when nothing was withheld,
 * `suppressedCount` only for a principal who may read the type), and the
 * terminology and capability projections are fixed.
 */

const json = (value: unknown): string => JSON.stringify(value, null, 2);

/** True when the principal holds the read grant the given resource type requires. */
export function principalMayReadType(principal: PrincipalSummary | undefined, resourceType: string): boolean {
  if (!principal?.permissions) return false;
  const required: GatePermission = requiredReadGrant(resourceType);
  return principal.permissions.includes(required) &&
    (required === 'patient:read' || principal.permissions.includes('patient:read'));
}

/** Projections that are fixed and not PHI-bearing: serialize and audit a few counters. */
export function finalizeCapabilities(ctx: FinalizeContext): Finalized {
  const simplified = ctx.data as { fhirVersion?: unknown; resources: unknown[] };
  return {
    ok: true,
    text: json(simplified),
    auditResourceType: 'CapabilityStatement',
    auditDetails: {
      fhirVersion: simplified.fhirVersion,
      resourceCount: simplified.resources.length
    }
  };
}

export async function finalizeSearch(ctx: FinalizeContext<FhirSearchInput>): Promise<Finalized> {
  const bundle = ctx.data as FhirBundle;
  const input = ctx.input;

  // Control flow is deliberately fail-closed: if authorization or masking
  // throws, nothing is pushed to maskedEntries, so the UNMASKED resource is
  // dropped rather than returned. What is added is visibility (suppressedCount)
  // so the caller can tell results were withheld instead of silently receiving
  // a short list.
  const maskedEntries: Array<{ resource: FhirResource | undefined }> = [];
  let suppressedCount = 0;
  if (bundle.entry) {
    for (const entry of bundle.entry) {
      if (entry.resource) {
        try {
          const authResult = await ctx.masking.maskResource(entry.resource);
          if (authResult.authorized) {
            maskedEntries.push({ ...entry, resource: authResult.maskedResource });
          } else {
            // Withheld by policy: counted, never logged with the payload.
            suppressedCount++;
          }
        } catch (error) {
          // Class only. The thrown object frequently carries the offending
          // resource, so it never reaches console.* or any log shipper.
          suppressedCount++;
          ctx.masking.recordMaskingFailure(entry.resource, error, 'search');
        }
      }
    }
  }

  // Reply metadata must not reveal what was withheld (M-11):
  //  - `total` counts upstream matches including suppressed ones, so it is
  //    omitted whenever anything was suppressed.
  //  - the upstream `next` link is never forwarded. It embeds the upstream base
  //    URL and paging state, and following it would bypass masking.
  //  - `suppressedCount` is only disclosed to a principal whose permissions
  //    allow reading the requested type.
  const result: Record<string, unknown> = {};
  if (suppressedCount === 0 && bundle.total !== undefined) {
    result.total = bundle.total;
  }
  result.returned = maskedEntries.length;
  if (principalMayReadType(ctx.principal, input.resourceType)) {
    result.suppressedCount = suppressedCount;
  }
  result.entries = maskedEntries.map(entry => ({
    id: entry.resource?.id,
    resource: entry.resource
  }));

  return {
    ok: true,
    text: json(result),
    auditResourceType: input.resourceType,
    auditDetails: {
      resultCount: maskedEntries.length,
      suppressedCount,
      params: input.params
    }
  };
}

export async function finalizeRead(ctx: FinalizeContext<FhirReadInput>): Promise<Finalized> {
  const authResult = await ctx.masking.maskResource(ctx.data as FhirResource);

  if (!authResult.authorized) {
    // The engine's reason text is never forwarded: the client gets the fixed
    // text for `phi_denied`, and the audit record carries the code. The engine
    // has already audited its own decision with its own reason.
    return {
      ok: false,
      denial: 'phi_denied',
      auditResourceType: ctx.input.resourceType,
      auditResourceId: ctx.input.id
    };
  }

  return {
    ok: true,
    text: json({ resource: authResult.maskedResource }),
    auditResourceType: ctx.input.resourceType,
    auditResourceId: ctx.input.id
  };
}

/** Writes reply with the id and version only; the written body never comes back. */
export function finalizeCreate(ctx: FinalizeContext<FhirCreateInput>): Finalized {
  const created = ctx.data as FhirResource;
  return {
    ok: true,
    text: json({ id: created.id, versionId: created.meta?.versionId }),
    auditResourceType: ctx.input.resourceType,
    auditResourceId: created.id
  };
}

export function finalizeUpdate(ctx: FinalizeContext<FhirUpdateInput>): Finalized {
  const updated = ctx.data as FhirResource;
  return {
    ok: true,
    text: json({ id: updated.id, versionId: updated.meta?.versionId }),
    auditResourceType: ctx.input.resourceType,
    auditResourceId: ctx.input.id
  };
}

export function finalizeExpand(ctx: FinalizeContext<TerminologyExpandInput>): Finalized {
  const projection = ctx.data as ExpandProjection;
  return {
    ok: true,
    text: json(projection),
    auditDetails: {
      url: ctx.input.url,
      filter: ctx.input.filter,
      resultCount: projection.contains.length
    }
  };
}

export function finalizeLookup(ctx: FinalizeContext<TerminologyLookupInput>): Finalized {
  const lookup = ctx.data as { valid?: unknown };
  return {
    ok: true,
    text: json(lookup),
    auditDetails: {
      system: ctx.input.system,
      code: ctx.input.code,
      found: lookup.valid
    }
  };
}

export function finalizeTranslate(ctx: FinalizeContext<TerminologyTranslateInput>): Finalized {
  const translation = ctx.data as { result?: unknown };
  return {
    ok: true,
    text: json(translation),
    auditDetails: {
      sourceCode: ctx.input.code,
      sourceSystem: ctx.input.system,
      targetSystem: ctx.input.targetSystem,
      success: translation.result
    }
  };
}
