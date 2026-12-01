import type { MutableJson, PseudonymSource } from './types.js';

/**
 * Keys that make an object a Coding or a Quantity rather than an Identifier or
 * ContactPoint, for the identifier-shaped pass.
 *
 * An Identifier is `{ use, type, system, value, period, assigner }`. A Quantity
 * is `{ value, comparator, unit, system, code }` and a Coding is
 * `{ system, version, code, display, userSelected }`. `system` and `value` are
 * therefore shared with Quantity, so the discriminator has to be the keys only
 * a Quantity or Coding has. Without this, every `valueQuantity` in the resource
 * would be tokenised and the clinical value destroyed.
 */
export const NON_IDENTIFIER_DISTINCTIVE_KEYS = [
  'code',
  'unit',
  'comparator',
  'userSelected',
  'version',
  'display'
] as const;

/** Keys a bare Reference can carry; anything else makes the object something else. */
export const REFERENCE_SHAPED_KEYS: readonly string[] = [
  'id',
  'extension',
  'reference',
  'type',
  'identifier',
  'display'
];

/**
 * Identifier-shaped object pass (H-7, requirement 4.4).
 *
 * Any object carrying a primitive `value` plus `system`, `use` or `type` is an
 * Identifier or ContactPoint wherever it sits: `groupIdentifier`,
 * `requisition`, `Telecom`, a field added by a future release. No dot-path
 * list can enumerate those, so the shape is the key. It is rebuilt as
 * `{ value: <token> }`: the real value, the namespace (`system`), the
 * `type` text, `period` and `assigner` are all dropped, but the element stays
 * an object so a consumer's schema still holds.
 *
 * Coding and Quantity share `system` (and Quantity `value`) with Identifier;
 * they are excluded by the keys only they carry. A rebuilt `{ value }` no
 * longer matches the shape, so the pass is idempotent.
 */
export function maskIdentifierShapes(
  node: unknown,
  seen: Set<unknown>,
  p: PseudonymSource
): void {
  if (!node || typeof node !== 'object' || seen.has(node)) {
    return;
  }
  seen.add(node);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      node[i] = maskIdentifierShape(node[i], p);
      maskIdentifierShapes(node[i], seen, p);
    }
    return;
  }

  const record = node as MutableJson;
  for (const key of Object.keys(record)) {
    record[key] = maskIdentifierShape(record[key], p);
    maskIdentifierShapes(record[key], seen, p);
  }
}

/** Returns the rebuilt object if `value` is Identifier-shaped, else `value`. */
function maskIdentifierShape(value: unknown, p: PseudonymSource): unknown {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return value;
  }
  const record = value as MutableJson;
  const has = (key: string): boolean =>
    Object.prototype.hasOwnProperty.call(record, key) && record[key] !== undefined;

  const raw = record.value;
  if (typeof raw !== 'string' && typeof raw !== 'number') {
    return value;
  }
  if (!(has('system') || has('use') || has('type'))) {
    return value;
  }
  if (NON_IDENTIFIER_DISTINCTIVE_KEYS.some(key => has(key))) {
    return value;
  }
  return { value: p.hashValue(`fhir-identifier-value:${String(raw)}`) };
}

/**
 * Bare-Reference pass (H-7, requirement 4.5).
 *
 * `pseudonymiseReferences()` keys on a string `reference`, so a Reference that
 * identifies its target ONLY by logical `identifier` (`requester`,
 * `basedOn[]`) or only by `display` walks straight past it. Such an object is
 * recognised by its key set being a subset of a Reference's, with `identifier`
 * or `display` present and no usable `reference` string; both are deleted.
 * Objects with any other key (Identifier, Coding, Quantity) are not matched.
 */
export function stripBareReferences(node: unknown, seen: Set<unknown>): void {
  if (!node || typeof node !== 'object' || seen.has(node)) {
    return;
  }
  seen.add(node);

  if (Array.isArray(node)) {
    node.forEach(item => stripBareReferences(item, seen));
    return;
  }

  const record = node as MutableJson;
  const keys = Object.keys(record);
  const referenceShaped =
    typeof record.reference !== 'string' &&
    keys.every(key => REFERENCE_SHAPED_KEYS.includes(key)) &&
    (keys.includes('identifier') || keys.includes('display'));

  if (referenceShaped) {
    delete record.identifier;
    delete record.display;
  }

  for (const key of Object.keys(record)) {
    stripBareReferences(record[key], seen);
  }
}
