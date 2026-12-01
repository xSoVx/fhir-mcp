import { z } from 'zod';
import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { requiredReadGrant } from '../types/resource-policy.js';
import type {
  AuditSpec,
  ExecutorContext,
  FhirToolName,
  FinalizeContext,
  Finalized,
  GatePermission,
  TerminologyToolName
} from './tool-types.js';
import {
  executeCapabilities,
  executeCreate,
  executeRead,
  executeSearch,
  executeUpdate
} from './fhir-tools.js';
import { executeExpand, executeLookup, executeTranslate } from './terminology-tools.js';
import {
  finalizeCapabilities,
  finalizeCreate,
  finalizeExpand,
  finalizeLookup,
  finalizeRead,
  finalizeSearch,
  finalizeTranslate,
  finalizeUpdate
} from './reply-shaping.js';
import {
  FhirCapabilitiesSchema,
  FhirSearchSchema,
  FhirReadSchema,
  FhirCreateSchema,
  FhirUpdateSchema,
  TerminologyExpandSchema,
  TerminologyLookupSchema,
  TerminologyTranslateSchema
} from './schemas.js';

/**
 * The tool registry (task 16.3, design findings F2 and F6; extended by 16.4):
 * one record per tool, the ONLY place a tool is described. `tools/list`, the
 * gate and the pipeline runner all read these records, so the published
 * contract cannot drift from what is enforced.
 *
 * Imports are runtime but acyclic: executors and reply hooks import only
 * `tool-types.ts`, providers, schemas and resource policy.
 */

/**
 * Permission a tool needs. A function receives the UNVALIDATED arguments,
 * because the gate checks permission before it parses them (an unauthorized
 * caller learns nothing about argument validity). It must be total and
 * fail closed on any input.
 */
export type ToolPermission = GatePermission | ((rawArgs: unknown) => GatePermission);

export interface ToolDefinition<S extends z.ZodType = z.ZodType> {
  readonly name: FhirToolName | TerminologyToolName;
  readonly description: string;
  /**
   * The only source of the permission a call needs. The gate reads it here;
   * a handler or caller can neither supply nor override it.
   */
  readonly permission: ToolPermission;
  /** Validates the arguments and generates the published `inputSchema`. */
  readonly schema: S;
  /** Stage 9: call upstream with validated input only; return UNMASKED data. */
  readonly executor: (input: z.output<S>, ctx: ExecutorContext) => Promise<unknown>;
  /** Stage 10: mask and shape the executor's data into the reply and the audit fields. */
  readonly finalize: (ctx: FinalizeContext<z.output<S>>) => Finalized | Promise<Finalized>;
  /** Stage 11: which audit record the runner emits. */
  readonly audit: AuditSpec;
  /** Fixed prefix of the client reply when the executor or the hook throws (a class or status follows). */
  readonly failureLabel: string;
}

/** Read permission for the resource type named in unvalidated arguments. */
const readGrantForArgs = (rawArgs: unknown): GatePermission =>
  requiredReadGrant((rawArgs as { resourceType?: unknown } | null | undefined)?.resourceType);

/** Keeps each record's executor and hook typed against its own schema, then erases S for the map. */
function define<S extends z.ZodType>(def: ToolDefinition<S>): ToolDefinition {
  return Object.freeze(def) as unknown as ToolDefinition;
}

const DEFINITIONS: readonly ToolDefinition[] = [
  define({
    name: 'fhir.capabilities',
    description: 'Get FHIR server capabilities and supported operations',
    permission: 'none',
    schema: FhirCapabilitiesSchema,
    executor: executeCapabilities,
    finalize: finalizeCapabilities,
    audit: { family: 'fhir', operation: 'capabilities', failureResourceType: 'CapabilityStatement' },
    failureLabel: 'Error getting capabilities'
  }),
  define({
    name: 'fhir.search',
    description: 'Search FHIR resources with parameters, pagination, and field selection',
    permission: readGrantForArgs,
    schema: FhirSearchSchema,
    executor: executeSearch,
    finalize: finalizeSearch,
    audit: { family: 'fhir', operation: 'search', failureResourceType: 'unknown' },
    failureLabel: 'Error searching resources'
  }),
  define({
    name: 'fhir.read',
    description: 'Read a specific FHIR resource by ID with optional field selection',
    permission: readGrantForArgs,
    schema: FhirReadSchema,
    executor: executeRead,
    finalize: finalizeRead,
    audit: { family: 'fhir', operation: 'read', failureResourceType: 'unknown' },
    failureLabel: 'Error reading resource'
  }),
  define({
    name: 'fhir.create',
    description: 'Create a new FHIR resource (requires write permissions)',
    permission: 'patient:write',
    schema: FhirCreateSchema,
    executor: executeCreate,
    finalize: finalizeCreate,
    audit: { family: 'fhir', operation: 'create', failureResourceType: 'unknown' },
    failureLabel: 'Error creating resource'
  }),
  define({
    name: 'fhir.update',
    description: 'Update an existing FHIR resource (requires write permissions)',
    permission: 'patient:write',
    schema: FhirUpdateSchema,
    executor: executeUpdate,
    finalize: finalizeUpdate,
    audit: { family: 'fhir', operation: 'update', failureResourceType: 'unknown' },
    failureLabel: 'Error updating resource'
  }),
  define({
    name: 'terminology.expand',
    description: 'Expand a ValueSet to get contained codes',
    permission: 'none',
    schema: TerminologyExpandSchema,
    executor: executeExpand,
    finalize: finalizeExpand,
    audit: { family: 'terminology', operation: 'expand' },
    failureLabel: 'Error expanding ValueSet'
  }),
  define({
    name: 'terminology.lookup',
    description: 'Look up properties and display for a code in a CodeSystem',
    permission: 'none',
    schema: TerminologyLookupSchema,
    executor: executeLookup,
    finalize: finalizeLookup,
    audit: { family: 'terminology', operation: 'lookup' },
    failureLabel: 'Error looking up code'
  }),
  define({
    name: 'terminology.translate',
    description: 'Translate a code from one system to another using ConceptMap',
    permission: 'none',
    schema: TerminologyTranslateSchema,
    executor: executeTranslate,
    finalize: finalizeTranslate,
    audit: { family: 'terminology', operation: 'translate' },
    failureLabel: 'Error translating code'
  })
];

/** The ONLY collection of tools, in publication order. A new tool is one entry above. */
export const TOOL_REGISTRY: ReadonlyMap<string, ToolDefinition> = new Map(
  DEFINITIONS.map((d) => [d.name, d] as const)
);

/**
 * Resolve the permission a call to `def` requires. Fails closed: a permission
 * function that throws demands `restricted:read`, which no default principal holds.
 */
export function resolvePermission(def: ToolDefinition, rawArgs: unknown): GatePermission {
  if (typeof def.permission !== 'function') return def.permission;
  try {
    return def.permission(rawArgs);
  } catch {
    return 'restricted:read';
  }
}

/** True for tools that mutate upstream data (they always need `patient:write`). */
export function isWriteTool(def: ToolDefinition): boolean {
  return def.permission === 'patient:write';
}

/**
 * Generate the MCP `inputSchema` from a zod schema. `io: 'input'` publishes what
 * a caller may send (a field with a default is optional); draft-7 matches the
 * dialect MCP clients expect. The `$schema` keyword is stripped, and the result
 * must be an object schema.
 */
export function inputSchemaFor(schema: z.ZodType): Tool['inputSchema'] {
  const json = z.toJSONSchema(schema, { io: 'input', target: 'draft-7' }) as Record<string, unknown>;
  delete json.$schema;
  if (json.type !== 'object') {
    throw new Error('Tool input schema must be a JSON object schema');
  }
  return json as Tool['inputSchema'];
}

/** The published `tools/list` payload, generated from the registry. */
export function publishedTools(): Tool[] {
  return Array.from(TOOL_REGISTRY.values(), (def) => ({
    name: def.name,
    description: def.description,
    inputSchema: inputSchemaFor(def.schema)
  }));
}
