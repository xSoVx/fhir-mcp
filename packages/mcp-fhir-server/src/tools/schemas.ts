import { z } from 'zod';
import { ELEMENT_MAX_LENGTH, ELEMENT_PATTERN, isValidElementParam } from '../providers/url-safety.js';
import { isR4ResourceType } from '../types/r4-resources.js';
import { isWritable } from '../types/resource-policy.js';
import type { WriteDenialReason } from './validation-reasons.js';

// FHIR tool schemas
//
// These are the single source of truth for argument validation (the pipeline's
// one schema parse, see security-gate.ts) AND for the published `tools/list`
// JSON Schema, which is generated from them in tool-registry.ts. The
// `.describe()` text is what clients see. There is no second validator: the
// former Joi-based `InputValidator` is gone and its rules live here.
//
// Rules that JSON Schema cannot express (R4 membership, write-type equality and
// the write allow-list, search-parameter rules) are refinements. They narrow
// what the gate accepts; the published schema stays a superset of it, so a
// client that follows `tools/list` is never refused for a shape it was told is
// valid. Issue messages are fixed text: they never carry the value that failed.
//
// Body size and depth are not here: they are bounded BEFORE parsing
// (`checkBodyLimits`, tools/body-limits.ts).

const FIXED_MESSAGE = 'Invalid arguments';

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/** Largest `_count` / `count`. */
export const MAX_SEARCH_COUNT = 1000;
const MAX_PARAM_VALUE_LENGTH = 500;
const MAX_PARAM_ARRAY_LENGTH = 100;
const MAX_PARAM_KEY_LENGTH = 100;
const MAX_ID_LENGTH = 64;

/** Search parameter names: an identifier (with dotted chains) or an underscore-led control name. */
const SEARCH_PARAM_KEY = /^[a-zA-Z][a-zA-Z0-9-_]*(\.[a-zA-Z][a-zA-Z0-9-_]*)*$|^_[a-zA-Z]+$/;
/** `_sort`: `field1,-field2` (dash for descending). */
const SORT_PATTERN = /^-?[a-zA-Z][a-zA-Z0-9_.-]*(,-?[a-zA-Z][a-zA-Z0-9_.-]*)*$/;
/** Resource id: 1-64 of letters, digits, dash, underscore, period. */
const FHIR_ID_PATTERN = /^[A-Za-z0-9\-_.]+$/;
/** These reach resources beyond the requested type, so they are off unless explicitly enabled. */
const ADVANCED_SEARCH_PARAMS: ReadonlySet<string> = new Set(['_include', '_revinclude', '_has', '_filter']);

const isValidId = (id: unknown): boolean =>
  typeof id === 'string' && id.length >= 1 && id.length <= MAX_ID_LENGTH && FHIR_ID_PATTERN.test(id);

/** Read allow-list: every concrete FHIR R4 resource type (the R4 policy registry). */
const R4ResourceTypeSchema = z.string().refine(isR4ResourceType, { message: FIXED_MESSAGE });

const ElementSchema = z.string().max(ELEMENT_MAX_LENGTH).regex(ELEMENT_PATTERN);
const ElementsSchema = z.array(ElementSchema).max(MAX_PARAM_ARRAY_LENGTH);

export interface SearchParamsOptions {
  /** Permit `_include`, `_revinclude`, `_has` and `_filter`. Off by default. */
  allowAdvancedSearchParams?: boolean;
}

/**
 * The rule set for a search `params` map, over a given value schema.
 *
 * Keys must match the identifier pattern; `_count` is an integer 1..1000;
 * `_sort` and `_elements` are validated; the advanced parameters are rejected
 * unless enabled. Values are forwarded as given: FHIR REST parameters are not
 * SQL and the upstream server owns their interpretation, so there is no
 * keyword deny-list and no text rewriting.
 */
function searchParamsRecord<V extends z.ZodType>(value: V, options: SearchParamsOptions) {
  const allowAdvanced = options.allowAdvancedSearchParams === true;
  return z.record(z.string(), value).superRefine((params, ctx) => {
    for (const [key, raw] of Object.entries(params as Record<string, unknown>)) {
      if (key.length > MAX_PARAM_KEY_LENGTH || !SEARCH_PARAM_KEY.test(key)) {
        ctx.addIssue({ code: 'custom', message: 'Unrecognized search parameter' });
        continue;
      }
      if (!allowAdvanced && ADVANCED_SEARCH_PARAMS.has(key.toLowerCase())) {
        ctx.addIssue({ code: 'custom', message: 'Search parameter not permitted' });
        continue;
      }
      if (!isValidSearchParamValue(key, raw)) {
        ctx.addIssue({ code: 'custom', message: 'Invalid search parameter value' });
      }
    }
  });
}

/** Key-specific value rules; the generic bounds are already in the value schema. */
function isValidSearchParamValue(key: string, value: unknown): boolean {
  switch (key) {
    case '_count': {
      if (Array.isArray(value)) return false;
      const count = typeof value === 'number' ? value : Number(String(value).trim());
      return Number.isInteger(count) && count >= 1 && count <= MAX_SEARCH_COUNT;
    }
    case '_sort':
      return typeof value === 'string' && SORT_PATTERN.test(value);
    case '_elements':
      return Array.isArray(value)
        ? value.every((v) => typeof v === 'string' && isValidElementParam(v))
        : typeof value === 'string' && isValidElementParam(value);
    default:
      return true;
  }
}

const StringParamValue = z.union([
  z.string().max(MAX_PARAM_VALUE_LENGTH),
  z.array(z.string().max(MAX_PARAM_VALUE_LENGTH)).max(MAX_PARAM_ARRAY_LENGTH)
]);

const ScalarParam = z.union([z.string().max(MAX_PARAM_VALUE_LENGTH), z.number(), z.boolean()]);
const ScalarParamValue = z.union([ScalarParam, z.array(ScalarParam).max(MAX_PARAM_ARRAY_LENGTH)]);

/**
 * The search `params` schema the tool uses: string or string-array values, which
 * is the published `tools/list` contract.
 */
export function searchParamsSchema(options: SearchParamsOptions = {}) {
  return searchParamsRecord(StringParamValue, options);
}

/**
 * The same rules over scalar values (string, number, boolean or arrays of
 * those). The wire contract is strings only, so the tool does not use this; it
 * is the rule set itself, exercised directly by the search-parameter property
 * test.
 */
export function scalarSearchParamsSchema(options: SearchParamsOptions = {}) {
  return searchParamsRecord(ScalarParamValue, options);
}

type WriteArgs = { resourceType: string; id?: string; resource: Record<string, unknown> };

/**
 * Write-tool rules (create and update), as one refinement:
 *   - the body must carry a string resourceType            -> resource_type_missing
 *   - it must equal the top-level resourceType             -> resource_type_mismatch
 *   - that type must be on the write allow-list            -> resource_type_not_allowed
 *   - then the body's own rules (id shape, Patient.name is an array, Observation
 *     status and code present) and, for update, the id    -> invalid_arguments
 * The first three attach a reason code; the gate maps them to audit reason codes.
 */
function checkWriteArgs(args: WriteArgs, ctx: z.RefinementCtx, requireId: boolean): void {
  const addReason = (reason: WriteDenialReason): void => {
    ctx.addIssue({ code: 'custom', message: FIXED_MESSAGE, params: { reason } });
  };
  const body = args.resource;
  const bodyType = body?.resourceType;
  if (typeof bodyType !== 'string') return addReason('resource_type_missing');
  if (args.resourceType !== bodyType) return addReason('resource_type_mismatch');
  // Writes use the narrower write allow-list, not the all-R4 read list.
  if (!isWritable(bodyType)) return addReason('resource_type_not_allowed');

  let ok = true;
  if (body.id && !isValidId(body.id)) ok = false;
  if (bodyType === 'Patient' && body.name && !Array.isArray(body.name)) ok = false;
  if (bodyType === 'Observation' && (!body.status || !body.code)) ok = false;
  if (requireId && !isValidId(args.id)) ok = false;
  if (!ok) ctx.addIssue({ code: 'custom', message: FIXED_MESSAGE });
}

// ---------------------------------------------------------------------------
// Tool schemas
// ---------------------------------------------------------------------------

export const FhirCapabilitiesSchema = z.object({
  baseUrl: z.string().optional().describe('Override base URL for capability statement')
});

export const FhirSearchSchema = z.object({
  resourceType: R4ResourceTypeSchema.describe('FHIR resource type to search'),
  params: searchParamsSchema()
    .optional()
    .default({})
    .describe('FHIR search parameters'),
  count: z.number().int().min(1).max(MAX_SEARCH_COUNT).optional().describe('Maximum number of results (_count parameter)'),
  sort: z.string().regex(SORT_PATTERN).optional().describe('Sort parameter (_sort)'),
  elements: ElementsSchema.optional().describe('Fields to include in results (_elements parameter)')
});

export const FhirReadSchema = z.object({
  resourceType: R4ResourceTypeSchema.describe('FHIR resource type'),
  id: z.string().min(1).max(MAX_ID_LENGTH).regex(FHIR_ID_PATTERN).describe('Resource ID'),
  elements: ElementsSchema.optional().describe('Fields to include in result (_elements parameter)')
});

export const FhirCreateSchema = z
  .object({
    resourceType: z.string().describe('FHIR resource type'),
    resource: z.record(z.string(), z.unknown()).describe('FHIR resource data')
  })
  .superRefine((args, ctx) => checkWriteArgs(args, ctx, false));

export const FhirUpdateSchema = z
  .object({
    resourceType: z.string().describe('FHIR resource type'),
    id: z.string().describe('Resource ID'),
    resource: z.record(z.string(), z.unknown()).describe('Updated FHIR resource data'),
    ifMatchVersionId: z.string().optional().describe('Version ID for optimistic concurrency control')
  })
  .superRefine((args, ctx) => checkWriteArgs(args, ctx, true));

// Terminology tool schemas
export const TerminologyExpandSchema = z.object({
  url: z.string().optional().describe('ValueSet canonical URL'),
  id: z.string().optional().describe('ValueSet identifier'),
  filter: z.string().optional().describe('Filter text for expansion'),
  count: z.number().optional().describe('Maximum number of codes to return'),
  offset: z.number().optional().describe('Offset for pagination')
});

export const TerminologyLookupSchema = z.object({
  system: z.string().describe('CodeSystem URI'),
  code: z.string().describe('Code to look up')
});

export const TerminologyTranslateSchema = z.object({
  code: z.string().describe('Source code'),
  system: z.string().describe('Source CodeSystem URI'),
  targetSystem: z.string().optional().describe('Target CodeSystem URI'),
  conceptMapUrlOrId: z.string().optional().describe('ConceptMap URL or identifier')
});

// Schema-inferred argument types (post-validation shapes)
export type FhirCapabilitiesInput = z.infer<typeof FhirCapabilitiesSchema>;
export type FhirSearchInput = z.infer<typeof FhirSearchSchema>;
export type FhirReadInput = z.infer<typeof FhirReadSchema>;
export type FhirCreateInput = z.infer<typeof FhirCreateSchema>;
export type FhirUpdateInput = z.infer<typeof FhirUpdateSchema>;
export type TerminologyExpandInput = z.infer<typeof TerminologyExpandSchema>;
export type TerminologyLookupInput = z.infer<typeof TerminologyLookupSchema>;
export type TerminologyTranslateInput = z.infer<typeof TerminologyTranslateSchema>;

// Auth tool schemas
export const AuthLoginSchema = z.object({
  flow: z.enum(['authorization_code', 'client_credentials']),
  clientId: z.string().optional(),
  authUrl: z.string().optional(),
  tokenUrl: z.string().optional(),
  scopes: z.array(z.string()).optional()
});
