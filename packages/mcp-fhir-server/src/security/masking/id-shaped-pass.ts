import type { MutableJson } from './types.js';

/**
 * A national-ID-shaped run: exactly nine digits that are not part of a longer
 * digit run. The lookarounds are what keep a 10+ digit number (a timestamp, an
 * accession number) and a 9-digit slice of one from matching.
 */
export const ID_SHAPED_RUN = /(?<!\d)\d{9}(?!\d)/g;
export const ID_SHAPED_REPLACEMENT = '[REDACTED-ID]';

/**
 * Element names whose string value is a technical or controlled value rather
 * than a human-readable label, and so is never rewritten by the value-level
 * pass. A 9-digit SNOMED `code` or an OID-bearing `url` is legitimate
 * terminology data; rewriting it would corrupt the resource. Everything NOT
 * listed here (`display`, `title`, `name`, `label`, `alias`, ...) is a label
 * and is scanned, so a new label-like element fails closed.
 */
export const VALUE_PASS_SKIPPED_ELEMENTS: ReadonlySet<string> = new Set([
  'code',
  'system',
  'url',
  'id',
  'reference',
  'fullUrl',
  'version',
  'contentType',
  'data',
  'hash',
  'resourceType',
  'valueCode',
  'valueUri',
  'valueUrl',
  'valueCanonical',
  'valueId',
  'valueOid',
  'valueUuid',
  'valueBase64Binary',
  'valueInteger',
  'valueDecimal'
]);

/**
 * Value-level pass: replace a nine-digit run inside any label-like string
 * with a marker, leaving the rest of the string intact.
 *
 * WHY: `scrubFreeText` removes `display` only outside Coding-shaped objects,
 * because `Coding.display` is terminology the consumer needs. A ValueSet
 * concept (`{ code, display }`) is Coding-shaped, so a patient banner pasted
 * into its `display` survived every name-keyed pass. The shape of the VALUE
 * is the only signal left.
 *
 * LEAST DESTRUCTIVE: only the matched digits are rewritten, not the string
 * and not the element. Strings with no nine-digit run are returned
 * unchanged, and technical elements (see VALUE_PASS_SKIPPED_ELEMENTS) are
 * never touched, so a 9-digit SNOMED `code` survives. No check-digit test is
 * applied: a mistyped national ID is still PHI, and a bare nine-digit run in
 * a human-readable label is rare enough that over-redaction costs little.
 */
export function maskIdShapedStrings(node: unknown, seen: Set<unknown>): void {
  if (!node || typeof node !== 'object' || seen.has(node)) {
    return;
  }
  seen.add(node);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      if (typeof node[i] === 'string') {
        // Array of strings (e.g. HumanName.given, alias): the element name
        // is on the parent, which already decided to recurse here.
        node[i] = redactIdRuns(node[i] as string);
      } else {
        maskIdShapedStrings(node[i], seen);
      }
    }
    return;
  }

  const record = node as MutableJson;
  for (const key of Object.keys(record)) {
    if (VALUE_PASS_SKIPPED_ELEMENTS.has(key)) {
      continue;
    }
    const value = record[key];
    if (typeof value === 'string') {
      record[key] = redactIdRuns(value);
    } else {
      maskIdShapedStrings(value, seen);
    }
  }
}

function redactIdRuns(value: string): string {
  // Bare, `Type/`-qualified and `#`-fragment pseudonym tokens are opaque
  // already; a lucky nine-digit stretch inside one is not an ID.
  if (/(^|[/#])PT_[A-Za-z0-9_-]{12}$/.test(value)) {
    return value;
  }
  return value.replace(ID_SHAPED_RUN, ID_SHAPED_REPLACEMENT);
}
