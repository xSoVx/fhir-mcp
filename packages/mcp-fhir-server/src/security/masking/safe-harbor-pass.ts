import type { MutableJson } from './types.js';

/** Element-name prefixes removed when Safe Harbor is on (45 CFR 164.514(b)(2)). */
export const SAFE_HARBOR_REMOVED_PREFIXES = ['deceased', 'multipleBirth'] as const;

/** FHIR `date` / `dateTime` / `instant` and their partial forms. */
export const FHIR_DATE_PATTERN = /^(\d{4})-\d{2}(?:-\d{2}(?:T[0-9:.]+(?:Z|[+-]\d{2}:\d{2})?)?)?$/;

/**
 * Safe Harbor generalisation (requirement 4.15; only when `safeHarbor` is on).
 *
 * Removes every `deceased*` and `multipleBirth*` element (and their `_x`
 * extension siblings) and cuts each date, dateTime and instant string to its
 * year. Dates are recognised by VALUE, not by element name, so a date in an
 * element nobody enumerated is still generalised. Not covered: the age-over-89
 * aggregation and geographic subdivisions, which Safe Harbor also requires.
 */
export function applySafeHarbor(node: unknown, seen: Set<unknown>): void {
  if (!node || typeof node !== 'object' || seen.has(node)) {
    return;
  }
  seen.add(node);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      node[i] = generaliseDate(node[i]);
      applySafeHarbor(node[i], seen);
    }
    return;
  }

  const record = node as MutableJson;
  for (const key of Object.keys(record)) {
    const bare = key.startsWith('_') ? key.slice(1) : key;
    if (SAFE_HARBOR_REMOVED_PREFIXES.some(prefix => bare.startsWith(prefix))) {
      delete record[key];
      continue;
    }
    record[key] = generaliseDate(record[key]);
    applySafeHarbor(record[key], seen);
  }
}

function generaliseDate(value: unknown): unknown {
  if (typeof value !== 'string') {
    return value;
  }
  const match = FHIR_DATE_PATTERN.exec(value);
  return match ? match[1] : value;
}
