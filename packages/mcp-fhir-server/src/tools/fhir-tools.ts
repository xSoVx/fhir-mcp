import { FhirResource } from '../types/fhir.js';
import type { ExecutorContext } from './tool-types.js';
import type {
  FhirCapabilitiesInput,
  FhirSearchInput,
  FhirReadInput,
  FhirCreateInput,
  FhirUpdateInput
} from './schemas.js';

/**
 * FHIR tool executors (task 16.4, invariant S1).
 *
 * Each executor is "call upstream, return data". It receives only the
 * schema-validated input and an `ExecutorContext` (providers, trace id, a
 * principal summary) and returns the UNMASKED upstream result. Authorization,
 * rate limiting, masking, reply shaping and audit all happen in the pipeline
 * runner (`pipeline.ts`) around the call. This module therefore imports no gate,
 * PHI guard, audit logger or security middleware, and a structural test keeps it
 * that way.
 */

/** The fixed capability projection (token-efficient; never the raw statement). */
export interface CapabilitiesProjection {
  fhirVersion: unknown;
  formats: unknown;
  resources: Array<{ type: string; interactions: string[] }>;
  terminologyOps: string[];
}

export async function executeCapabilities(
  _input: FhirCapabilitiesInput,
  ctx: ExecutorContext
): Promise<CapabilitiesProjection> {
  const capabilities = await ctx.fhir.getCapabilities();

  // Simplify the capability statement for token efficiency.
  return {
    fhirVersion: capabilities.fhirVersion,
    formats: capabilities.format,
    resources: capabilities.rest?.[0]?.resource?.map(r => ({
      type: r.type,
      interactions: (r.interaction ?? []).map(i => i.code)
    })) || [],
    terminologyOps: capabilities.rest?.[0]?.operation?.map(op => op.name) || []
  };
}

export async function executeSearch(input: FhirSearchInput, ctx: ExecutorContext) {
  return ctx.fhir.search(input.resourceType, input.params, input.elements, input.count, input.sort);
}

export async function executeRead(input: FhirReadInput, ctx: ExecutorContext): Promise<FhirResource> {
  return ctx.fhir.read(input.resourceType, input.id, input.elements);
}

export async function executeCreate(input: FhirCreateInput, ctx: ExecutorContext): Promise<FhirResource> {
  // The gate has already proven body and top-level types are equal.
  const resource = { ...input.resource, resourceType: input.resourceType };
  return ctx.fhir.create(input.resourceType, resource);
}

export async function executeUpdate(input: FhirUpdateInput, ctx: ExecutorContext): Promise<FhirResource> {
  const resource = { ...input.resource, resourceType: input.resourceType };
  return ctx.fhir.update(input.resourceType, input.id, resource, input.ifMatchVersionId);
}
