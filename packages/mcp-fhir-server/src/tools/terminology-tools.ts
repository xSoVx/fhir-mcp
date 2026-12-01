import type { TerminologyLookup, TerminologyTranslate } from '../types/fhir.js';
import type { ExecutorContext } from './tool-types.js';
import type {
  TerminologyExpandInput,
  TerminologyLookupInput,
  TerminologyTranslateInput
} from './schemas.js';

/**
 * Terminology tool executors (task 16.4, invariant S1): call upstream and
 * return data. Gate, rate limit, reply shaping and audit run in the pipeline
 * runner. This module imports no gate, PHI guard or audit logger.
 */

/** Fixed, PHI-safe projection of a ValueSet $expand response. */
export interface ExpandProjection {
  url?: string;
  version?: string;
  /** 0 when the expansion has no `contains`; never throws. */
  total: number;
  contains: Array<{ system?: string; code?: string; display?: string }>;
}

const optionalString = (value: unknown): string | undefined =>
  typeof value === 'string' ? value : undefined;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Build the fixed expansion projection. Only url, version, total and
 * contains[].system/code/display are copied; every other field is dropped.
 */
export function projectExpansion(valueSet: unknown): ExpandProjection {
  const root = isRecord(valueSet) ? valueSet : {};
  const expansion = isRecord(root.expansion) ? root.expansion : {};
  const rawContains = Array.isArray(expansion.contains) ? expansion.contains : undefined;

  const contains = (rawContains ?? []).filter(isRecord).map(entry => {
    const item: { system?: string; code?: string; display?: string } = {};
    const system = optionalString(entry.system);
    const code = optionalString(entry.code);
    const display = optionalString(entry.display);
    if (system !== undefined) item.system = system;
    if (code !== undefined) item.code = code;
    if (display !== undefined) item.display = display;
    return item;
  });

  const projection: ExpandProjection = {
    total: rawContains === undefined
      ? 0
      : typeof expansion.total === 'number' && Number.isFinite(expansion.total)
        ? expansion.total
        : contains.length,
    contains
  };
  const url = optionalString(root.url);
  const version = optionalString(root.version);
  if (url !== undefined) projection.url = url;
  if (version !== undefined) projection.version = version;
  return projection;
}

/** Call upstream, return the fixed projection (task 16.4: no gate, guard or audit here). */
export async function executeExpand(input: TerminologyExpandInput, ctx: ExecutorContext): Promise<ExpandProjection> {
  const expansion = await ctx.terminology.expand(
    input.url,
    input.id,
    input.filter,
    input.count,
    input.offset
  );
  return projectExpansion(expansion);
}

export async function executeLookup(input: TerminologyLookupInput, ctx: ExecutorContext): Promise<TerminologyLookup> {
  return ctx.terminology.lookup(input.system, input.code);
}

export async function executeTranslate(
  input: TerminologyTranslateInput,
  ctx: ExecutorContext
): Promise<TerminologyTranslate> {
  return ctx.terminology.translate(
    input.code,
    input.system,
    input.targetSystem,
    input.conceptMapUrlOrId
  );
}