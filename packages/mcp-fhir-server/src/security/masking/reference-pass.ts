import type { LogicalIdPolicy } from '../../types/phi-types.js';
import { FRAGMENT_SCOPE, URN_SCOPE } from './pseudonym.js';
import type { MutableJson, PseudonymSource } from './types.js';

/*
 * RE-IDENTIFICATION: one subject, one token (lane I)
 * ==================================================
 *
 * THE TWO PATHS THIS PASS CLOSES
 * ------------------------------
 * A live audit against HAPI found masked output still supported a complete
 * pivot back to the patient, by two independent routes:
 *
 *   1. `Resource.id` was never masked. A Patient pseudonymised to
 *      `PT_<12ch>` still shipped `id: "000000026"`. The pseudonym closed
 *      nothing: anyone holding the "de-identified" output could re-read the
 *      original resource directly.
 *
 *   2. Reference exposure was TYPE-DEPENDENT. `Condition.subject`,
 *      `Procedure.subject` and `MedicationRequest.subject` had no masking
 *      rule, so `Patient/<id>` survived raw, while `Observation.subject` and
 *      `Encounter.subject` did have one.
 *
 * WHY UNIFIED DERIVATION COMES FIRST
 * ----------------------------------
 * Lane F argued against bolting on a reference rewriter, and the reason was
 * real. The pre-existing `{ field: 'subject', maskingType: 'hash' }` rule
 * HMACs the STRINGIFIED Reference OBJECT, whereas a rewriter naturally HMACs
 * the BARE id. Same patient, two different `PT_` tokens in one document -
 * which destroys the within-session join the engine deliberately preserves
 * and would make a reader conclude these are two different people. A visibly
 * raw id is a bug you can see; silently wrong linkage is a bug you cannot.
 *
 * Worse, the old `subject` rule did not even give ONE token per patient. It
 * keyed on `JSON.stringify(reference)`, so `{ reference: 'Patient/7' }` and
 * `{ reference: 'Patient/7', display: 'Tamar' }` - the same patient, cited
 * twice with and without a display name - already hashed to DIFFERENT tokens.
 * The join it was protecting worked only by coincidence.
 *
 * So every token in this engine now comes from exactly one function,
 * `tokenForSubject(scope, id)`, and every site that can emit a subject token
 * routes through it:
 *
 *   Resource.id                  -> tokenForSubject(resourceType, id)
 *   Reference.reference          -> tokenForSubject(referencedType, id)
 *   Bundle.entry[].fullUrl       -> tokenForSubject(referencedType, id)
 *   { field: 'subject', 'hash' } -> the same rewriter, hence the same token
 *
 * One patient therefore yields ONE token whether it appears as `Patient.id`,
 * as `Condition.subject.reference`, or as `Encounter.subject` - and the join
 * a reader needs is preserved rather than silently corrupted.
 */

/**
 * Rule table for this pass: the reference grammars it parses.
 *
 * Matches a relative FHIR reference: `Type/id`, optionally versioned.
 *
 * `Type` is anchored to the FHIR resource-name shape (upper camel) so a
 * string that merely contains a slash - a URL path fragment, a free-text
 * value - is not mistaken for a reference and silently rewritten.
 *
 * The id character class is FHIR's [A-Za-z0-9-.] PLUS underscore. The extra
 * character is not laxity: our own pseudonym tokens are `PT_` + base64url,
 * which contains `_`, so a parser restricted to the conformant charset cannot
 * recognise a reference it has already rewritten. That made the rewrite
 * non-idempotent, and a second pass DELETED the reference or hashed it into a
 * second, different token for the same patient. Widening here is what lets
 * isPseudonymToken() short-circuit instead.
 */
export const RELATIVE_REFERENCE =
  /^([A-Z][A-Za-z]+)\/([A-Za-z0-9\-._]{1,64})(\/_history\/[A-Za-z0-9\-._]{1,64})?$/;

/** The `.../Type/id` tail of an absolute reference or a Bundle `fullUrl`. */
export const ABSOLUTE_REFERENCE =
  /^[A-Za-z][A-Za-z0-9+.-]*:\/\/.*?\/([A-Z][A-Za-z]+)\/([A-Za-z0-9\-._]{1,64})(\/_history\/[A-Za-z0-9\-._]{1,64})?$/;

/** `urn:uuid:...` / `urn:oid:...` - Bundle-local, no resource type. */
export const URN_REFERENCE = /^(urn:(?:uuid|oid):)(.+)$/;

/**
 * Replace `Resource.id` with the subject token, on the outer resource and on
 * every nested resource in `contained[]` / `entry[].resource`.
 *
 * THE DECISION: TOKENISE, DO NOT REMOVE
 * -------------------------------------
 * Removal looks like the stronger option and is not. Three reasons, in
 * increasing order of importance:
 *
 * 1. It is not actually reachable without a second change. The
 *    `{ field: '*' }` wildcard at RESTRICTED deliberately spares `id`, so a
 *    stripped resource still tells the consumer WHAT it was. Drop `id` too
 *    and a RESTRICTED resource collapses to `{ resourceType }` - byte for
 *    byte identical to `redactedStub()`, the fail-closed marker for "we
 *    refused to descend into this". A consumer would no longer be able to
 *    tell a legitimately-stripped Coverage from a structure the engine
 *    rejected, and that distinction is the only diagnostic the stub carries.
 *
 * 2. References are now rewritten to `Patient/PT_xxx`. Remove `id` and every
 *    one of those tokens points at a resource that no longer declares it: the
 *    model is handed a handle it can never resolve, in a response that
 *    contains the very resource it refers to. That is lane F's "silently
 *    wrong linkage" hazard in its other direction - and it is worse here,
 *    because a dangling reference reads as "this patient is not in this
 *    response" rather than as an error.
 *
 * 3. Tokenising closes the re-identification path completely, so the extra
 *    protection removal would buy is zero. The token is HMAC-SHA256 under 32
 *    random bytes generated per session, never persisted and never logged; it
 *    is not invertible, and it is not stable across sessions, so it cannot be
 *    replayed against HAPI or joined to a previous export.
 *
 * WHAT TOKENISING DOES COST, STATED PLAINLY
 * -----------------------------------------
 * The token is a within-session linkage handle: a reader can tell that two
 * resources concern the same person. That is deliberate, it is the exact
 * property `hashValue` was designed around (see its own comment), and it is
 * a k-anonymity consideration rather than a direct-identifier one - the
 * HIPAA-style surface the audit was about is closed either way. A caller who
 * needs linkage destroyed as well should construct the engine with
 * `logicalIdPolicy: 'remove'` and accept the dangling references, or rotate
 * the session key between resources.
 *
 * This choice is consistent with how `Reference.reference` is treated, which
 * was the requirement: both become the same token, neither is deleted, and
 * the output keeps the shape of a FHIR resource graph rather than becoming a
 * set of disconnected fragments.
 */
export function pseudonymiseLogicalIds(
  resource: unknown,
  scope: string,
  p: PseudonymSource,
  logicalIdPolicy: LogicalIdPolicy,
  seen: Set<unknown> = new Set<unknown>()
): void {
  // Cycle guard. deepClone() preserves shared references, so a resource whose
  // contained[] points back at itself is a real cyclic graph here, not a
  // hypothetical -- and without this the recursion below blows the stack.
  // Visited-once and never un-marked: an id only needs tokenising once, and a
  // node reachable twice was already done the first time.
  if (!resource || typeof resource !== 'object' || seen.has(resource)) {
    return;
  }
  seen.add(resource);
  const record = resource as MutableJson;

  if (typeof record.id === 'string' && record.id.length > 0) {
    record.id =
      logicalIdPolicy === 'remove'
        ? undefined
        : p.isPseudonymToken(record.id)
          ? record.id
          : p.tokenForSubject(scope, record.id);
  }

  // Nested resources are FRAGMENT-scoped when they are contained, and
  // server-scoped when they arrive as Bundle entries - the two are different
  // id spaces and must not share a token.
  if (Array.isArray(record.contained)) {
    for (const child of record.contained) {
      pseudonymiseLogicalIds(child, FRAGMENT_SCOPE, p, logicalIdPolicy, seen);
    }
  }

  if (Array.isArray(record.entry)) {
    for (const entry of record.entry) {
      if (!entry || typeof entry !== 'object') continue;
      const nested = (entry as MutableJson).resource;
      if (nested && typeof nested === 'object') {
        const nestedType = (nested as MutableJson).resourceType;
        pseudonymiseLogicalIds(
          nested,
          typeof nestedType === 'string' ? nestedType : '',
          p,
          logicalIdPolicy,
          seen
        );
      }
    }
  }
}

/**
 * Rewrite every `Reference` in the graph - at ANY depth, on ANY element, on
 * ANY resource type.
 *
 * WHY THIS IS STRUCTURAL AND NOT (ONLY) A MASKING RULE
 * ---------------------------------------------------
 * Exactly the argument `scrubExtensions()` makes for extensions, and it
 * applies to references for the same reason. `MaskingRule.field` is a fixed
 * dot-path; a `Reference` has no fixed path. It appears on `subject`,
 * `patient`, `beneficiary`, `basedOn`, `partOf`, `link[].other`,
 * `insurance[].coverage`, inside a contained resource, inside a Bundle entry,
 * and on elements added by every future FHIR release. The type-dependent gap
 * the audit found IS the finite-path approach failing: four resource types
 * had a `subject` rule and three did not, and nothing in the design made that
 * visible.
 *
 * `GLOBAL_REFERENCE_MASKING_RULES` still declares the common person-valued
 * elements, because a declared rule is what a reviewer reads. But the
 * guarantee is this pass, because a guarantee that depends on someone having
 * enumerated a path is not a guarantee.
 *
 * WHAT SURVIVES, AND WHY
 * ----------------------
 * The reference is REWRITTEN, not deleted: `Patient/000000026` becomes
 * `Patient/PT_xxxxxxxxxxxx`. The resource TYPE is preserved on purpose - a
 * reader must still be able to tell that an Observation is about a Patient
 * rather than a Device, and the type is not identifying. `Reference.type` is
 * kept for the same reason.
 *
 * `display` and `identifier` are DROPPED. `Reference.display` is free text
 * and in practice holds the patient's name; `Reference.identifier` is a full
 * `Identifier`, i.e. the national ID, reachable by no `subject` dot-path at
 * all. Both would walk straight past a rule that only rewrote the
 * `reference` string.
 *
 * An unrecognised reference string is REMOVED rather than guessed at: the
 * parser anchors on the FHIR `Type/id` shape, and anything outside it fails
 * closed.
 */
export function pseudonymiseReferences(
  node: unknown,
  seen: Set<unknown>,
  p: PseudonymSource
): void {
  if (!node || typeof node !== 'object' || seen.has(node)) {
    return;
  }
  seen.add(node);

  if (Array.isArray(node)) {
    node.forEach(item => pseudonymiseReferences(item, seen, p));
    return;
  }

  const record = node as MutableJson;

  // A Reference is identified by carrying a string `reference` - the one
  // structural signature the datatype has.
  if (typeof record.reference === 'string') {
    const rewritten = pseudonymiseReferenceString(record.reference, p);
    record.reference = rewritten;
    // Free text and a nested Identifier are the two PHI carriers a
    // reference-string rewrite does not touch.
    if (Object.prototype.hasOwnProperty.call(record, 'display')) {
      record.display = undefined;
    }
    if (Object.prototype.hasOwnProperty.call(record, 'identifier')) {
      record.identifier = undefined;
    }
  }

  // `Bundle.entry[].fullUrl` is an absolute URL ending in `/Type/id`. It is
  // not a Reference, carries no `reference` key, and leaks the same id plus
  // the origin server - which together are a dereferenceable handle.
  if (typeof record.fullUrl === 'string') {
    record.fullUrl = pseudonymiseReferenceString(record.fullUrl, p);
  }

  for (const key of Object.keys(record)) {
    if (key === 'reference' || key === 'fullUrl') continue;
    pseudonymiseReferences(record[key], seen, p);
  }
}

/**
 * Rewrite one reference string, routing through `tokenForSubject` so the
 * result agrees with what `Resource.id` became.
 *
 * Idempotent: a reference whose id is already a token is returned unchanged,
 * which is what lets the declared `{ subject: hash }` rules run AFTER this
 * pass without double-hashing and splitting one patient into two tokens.
 *
 * An absolute reference is collapsed to its relative form. The base URL is
 * provenance - `https://hapi.example.org/fhir/Patient/000000026` is a
 * complete re-identification recipe on its own - and is dropped for the same
 * reason lane F removed `meta.source` outright rather than hashing it.
 */
export function pseudonymiseReferenceString(
  reference: string,
  p: PseudonymSource
): string | undefined {
  if (reference.length === 0) {
    return undefined;
  }

  // Fragment reference into contained[].
  if (reference.startsWith('#')) {
    const fragment = reference.slice(1);
    if (fragment.length === 0) return undefined;
    if (p.isPseudonymToken(fragment)) return reference;
    return '#' + p.tokenForSubject(FRAGMENT_SCOPE, fragment);
  }

  const relative = RELATIVE_REFERENCE.exec(reference);
  if (relative) {
    return rebuildReference(relative[1], relative[2], p);
  }

  const absolute = ABSOLUTE_REFERENCE.exec(reference);
  if (absolute) {
    return rebuildReference(absolute[1], absolute[2], p);
  }

  const urn = URN_REFERENCE.exec(reference);
  if (urn) {
    if (p.isPseudonymToken(urn[2])) return reference;
    return urn[1] + p.tokenForSubject(URN_SCOPE, urn[2]);
  }

  // Not a shape we parse. Fail closed: a reference we cannot decompose is a
  // reference we cannot prove is safe.
  return undefined;
}

/**
 * `Type/id` -> `Type/<token>`. `_history` is deliberately NOT carried over:
 * a version id is server bookkeeping that narrows the resource further, and
 * it is of no use to a consumer that can no longer dereference anything.
 */
function rebuildReference(resourceType: string, id: string, p: PseudonymSource): string {
  // IDEMPOTENCE. Re-entered on every re-apply of a `{ subject: hash }` rule,
  // and Observation/Encounter/DiagnosticReport/DocumentReference carry that
  // rule TWICE now (global + per-type). Without this short-circuit the second
  // pass tokenises a token and the patient acquires a second identity.
  //
  // Note the emitted id is deliberately NOT a conformant FHIR id -- `_` is
  // outside [A-Za-z0-9-.]. That is inherited from the PT_ token format, which
  // lane D owns and the canary suite pins; de-identified output is an
  // analytical artifact, not a resource to be PUT back to a server, and a
  // token a reader can recognise on sight is worth more here than syntactic
  // conformance. Flagged rather than silently accepted.
  if (p.isPseudonymToken(id)) {
    return `${resourceType}/${id}`;
  }
  return `${resourceType}/${p.tokenForSubject(resourceType, id)}`;
}

/**
 * Reference-aware `hash`.
 *
 * This is what makes the DECLARED rules and the STRUCTURAL pass agree instead
 * of fight. `{ field: 'subject', maskingType: 'hash' }` used to HMAC
 * `JSON.stringify(subject)` - a different token for the same patient whenever
 * the Reference object differed by so much as a `display` string, and a
 * different token again from anything a reference rewriter produced. Routed
 * here, a `hash` rule aimed at a Reference performs the same rewrite as the
 * structural pass and therefore yields the same token; because that rewrite
 * is idempotent, running both is a no-op the second time.
 *
 * Non-reference values keep the previous behaviour exactly, including the
 * case the canary suite pins: `{ field: 'identifier', maskingType: 'hash' }`
 * on an `Identifier[]` still collapses the WHOLE ARRAY to one opaque token
 * rather than mapping element-wise, which is what takes nested
 * `assigner.display` down with it.
 */
export function hashReferenceAware(value: unknown, p: PseudonymSource): unknown {
  if (typeof value === 'string') {
    // A bare reference-shaped string (some profiles inline one).
    if (
      RELATIVE_REFERENCE.test(value) ||
      ABSOLUTE_REFERENCE.test(value) ||
      value.startsWith('#')
    ) {
      return pseudonymiseReferenceString(value, p);
    }
    return p.hashValue(value);
  }

  if (Array.isArray(value)) {
    // An array of References is rewritten element-wise so each keeps its own
    // token; any other array (notably Identifier[]) keeps the legacy
    // whole-array hash. Checked on EVERY element, so a mixed array is not
    // treated as references on the strength of its first entry.
    if (
      value.length > 0 &&
      value.every(
        item => isReferenceObject(item) && typeof (item as MutableJson).reference === 'string'
      )
    ) {
      return value.map(item => hashReferenceAware(item, p));
    }
    return p.hashValue(value);
  }

  if (isReferenceObject(value)) {
    const source = value as MutableJson;
    const rebuilt: MutableJson = {
      // Not necessarily a string: pseudonymiseReferences() sets it to
      // `undefined` for a shape it refused to parse, and this rule can run
      // after that. Re-deriving from a non-string would be meaningless, so the
      // fail-closed result is carried forward rather than re-entered.
      reference:
        typeof source.reference === 'string'
          ? pseudonymiseReferenceString(source.reference, p)
          : undefined
    };
    // `type` is not identifying and tells the consumer what was pointed at.
    if (typeof source.type === 'string') {
      rebuilt.type = source.type;
    }
    // `display` and `identifier` are intentionally absent: see
    // pseudonymiseReferences().
    return rebuilt;
  }

  return p.hashValue(value);
}

/**
 * A `Reference` is identified by the PRESENCE of a `reference` key, not by its
 * value being a string.
 *
 * The difference is load-bearing. pseudonymiseReferences() sets `reference` to
 * `undefined` when it refuses to parse a shape, and a subsequent `hash` rule
 * aimed at that element must still treat it as a Reference. Testing
 * `typeof === 'string'` made the two layers disagree: the rule stopped seeing
 * a Reference, fell through to hashing `JSON.stringify({})`, and replaced the
 * whole element with an opaque token - turning a fail-closed removal into a
 * misleading pseudonym.
 */
function isReferenceObject(value: unknown): boolean {
  return (
    !!value &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.prototype.hasOwnProperty.call(value, 'reference')
  );
}
