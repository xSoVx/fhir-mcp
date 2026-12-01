import type { MutableJson } from './types.js';

/**
 * Rule table for this pass: the two element names that can hold an
 * `Extension[]` anywhere in FHIR.
 *
 * `modifierExtension` is included deliberately. It has exactly the same
 * free-form `value[x]` payload as `extension`, and differs only in that a
 * consumer is FORBIDDEN from ignoring it -- which makes leaving it unmasked
 * strictly worse than leaving `extension` unmasked, not safer.
 */
export const EXTENSION_ELEMENTS: readonly string[] = ['extension', 'modifierExtension'];

/**
 * Structurally redact every `extension` / `modifierExtension` array in the
 * graph -- at ANY depth, on ANY element, on ANY resource type.
 *
 * WHY THIS IS NOT A MASKING RULE
 * ------------------------------
 * `MaskingRule.field` is a fixed dot-path. Extensions are the one FHIR
 * construct with no fixed path: a resource may carry one on itself, on any
 * backbone element, on any datatype, nested arbitrarily deep inside another
 * extension, and -- the surface that has no dot-path at all -- on a PRIMITIVE
 * via its `_field` sibling (`_birthDate.extension[]`). No finite list of
 * paths covers that, so the guarantee has to be structural or it is not a
 * guarantee. That is also why this runs unconditionally rather than being
 * selected per PHI level: a rule you can forget to select is a rule that gets
 * forgotten.
 *
 * WHY A WHITELIST, NOT A LIST OF `value[x]` NAMES
 * ----------------------------------------------
 * An extension's payload is `value[x]`, where `[x]` ranges over every FHIR
 * datatype: `valueString`, `valueIdentifier`, `valueHumanName`,
 * `valueAddress`, `valueAttachment`, `valueReference` and ~50 more, with new
 * ones added every release. Enumerating them -- or matching /^value[A-Z]/ --
 * closes only the shapes someone thought of, and closes nothing at all for a
 * non-conformant extension that hangs PHI off some other key.
 *
 * So each extension is REBUILT from a whitelist rather than filtered by a
 * blacklist. `url` survives, so the consumer is still told WHICH extension was
 * present -- the same bargain Attachment.data strikes with contentType. Nested
 * `extension` arrays are recursed into. Every other key, conformant value[x]
 * or not, is dropped. A choice type that does not exist yet is already
 * handled.
 */
export function scrubExtensions(
  node: unknown,
  seen: Set<unknown>,
  maxNestingDepth: number
): void {
  if (!node || typeof node !== 'object' || seen.has(node)) {
    return;
  }
  // Visited-once, never un-marked: deepClone preserves shared references, so
  // a node reachable twice has already been scrubbed the first time. This
  // also terminates on the cyclic graphs deepClone is built to survive.
  seen.add(node);

  if (Array.isArray(node)) {
    node.forEach(item => scrubExtensions(item, seen, maxNestingDepth));
    return;
  }

  const record = node as MutableJson;
  for (const key of Object.keys(record)) {
    if (EXTENSION_ELEMENTS.includes(key)) {
      record[key] = redactExtensionArray(record[key], 1, maxNestingDepth);
      continue;
    }
    scrubExtensions(record[key], seen, maxNestingDepth);
  }
}

/** Rebuild an `Extension[]`. Anything that is not one is dropped, not kept. */
function redactExtensionArray(
  value: unknown,
  depth: number,
  maxNestingDepth: number
): MutableJson[] | undefined {
  if (!Array.isArray(value) || depth > maxNestingDepth) {
    return undefined;
  }
  // Entries that are not extensions at all are DROPPED, not kept as holes.
  return value
    .map(extension => redactExtension(extension, depth, maxNestingDepth))
    .filter((extension): extension is MutableJson => extension !== undefined);
}

/** Rebuild ONE extension from `{ url, extension, modifierExtension }`. */
function redactExtension(
  extension: unknown,
  depth: number,
  maxNestingDepth: number
): MutableJson | undefined {
  if (!extension || typeof extension !== 'object' || Array.isArray(extension)) {
    return undefined;
  }

  const source = extension as MutableJson;
  const kept: MutableJson = {};
  if (typeof source.url === 'string') {
    kept.url = source.url;
  }
  for (const element of EXTENSION_ELEMENTS) {
    if (Object.prototype.hasOwnProperty.call(source, element)) {
      const nested = redactExtensionArray(source[element], depth + 1, maxNestingDepth);
      if (nested !== undefined) {
        kept[element] = nested;
      }
    }
  }
  return kept;
}
