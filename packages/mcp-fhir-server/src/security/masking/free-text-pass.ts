import type { MutableJson } from './types.js';

/**
 * FREE-TEXT element names -- the category scrubFreeText() closes.
 *
 * Every one of these is human-authored prose that FHIR does not constrain, and
 * that export pipelines routinely fill with the patient banner. They are matched
 * by NAME at any depth rather than by path, because the per-type/per-path
 * approach is precisely what failed: see GLOBAL_FREE_TEXT_MASKING_RULES for the
 * five resource types this was confirmed leaking on.
 *
 * `text` is in this set but is only removed when its value is a STRING. That
 * single condition separates the two unrelated FHIR elements that share the
 * name: `CodeableConcept.text` / `Annotation.text` / `Dosage.text` (string,
 * prose, removed here) from `DomainResource.text` (a Narrative OBJECT, handled
 * by GLOBAL_NARRATIVE_MASKING_RULES, which can also SCRUB rather than remove it
 * under narrativePolicy 'scrub'). Keying on the value's type rather than on the
 * path is what lets one rule serve both without the narrative policy losing
 * control of the narrative.
 */
export const FREE_TEXT_ELEMENTS = [
  'text',
  'description',
  'title',
  'comment',
  // H-7 (requirement 4.6). Each is prose in at least one resource type:
  // `ServiceRequest.patientInstruction`, `DiagnosticReport.conclusion`,
  // `summary` (e.g. `CarePlan.activity.detail`-adjacent summaries) and
  // `notes`. As with `text`, they are removed only when the value is a STRING,
  // so a CodeableConcept-valued `summary` is left to the walk into its own
  // children rather than being deleted wholesale.
  'patientInstruction',
  'conclusion',
  'summary',
  'notes',
  // The string-typed `value[x]` variants that carry arbitrary prose. Matched by
  // name, string-valued only. DELIBERATELY not every string `value[x]`:
  // `valueCode`, `valueUri`, `valueId` and friends are controlled or technical
  // values whose removal would corrupt clinical meaning, and they are not prose.
  'valueString',
  'valueMarkdown'
] as const;

/**
 * Keys that make an object an Attachment rather than something else with a
 * `url`.
 *
 * `url` is removed ONLY inside an Attachment. It cannot be removed by name: an
 * `Extension` is `{ url, ... }` where the url is the extension's IDENTITY, and a
 * canonical resource (ValueSet, CodeSystem) carries its identity in a top-level
 * `url` too. Requiring one DISTINCTIVE Attachment key separates them -- a
 * scrubbed extension is `{ url }` or `{ url, extension }` and matches none of
 * these, while `presentedForm[]: { title, url }` matches on `title`.
 */
export const ATTACHMENT_DISTINCTIVE_KEYS = [
  'contentType',
  'data',
  'size',
  'hash',
  'creation',
  'title',
  'language'
] as const;

/**
 * Keys that make an object a Coding, in which `display` is a TERMINOLOGY label
 * and must survive.
 *
 * This is the `display` half of the same distinction. `Reference.display` is a
 * human label for a referenced record, and for a Patient reference that label is
 * the patient's name -- `{ reference: 'Patient/x', display: 'Tamar Cohen' }`.
 * `Coding.display` is "Hemoglobin". Removing both would de-identify nobody extra
 * and would strip the clinical meaning out of every coded element in the
 * resource, which is the "de-identifier that corrupts clinical data" failure
 * mode GLOBAL_REFERENCE_MASKING_RULES warns about at length.
 *
 * The distinction is in the SHAPE of the containing object, not in the path, so
 * a dot-path rule genuinely cannot make it and this pass can.
 */
export const CODING_DISTINCTIVE_KEYS = ['system', 'code', 'version', 'userSelected'] as const;

/**
 * Structurally remove every FREE-TEXT element in the graph -- at ANY depth, on
 * ANY element, on ANY resource type. Also covers Attachment `url`/`data` and
 * NESTED Narratives (`text.div` below the root), which is why this module is
 * the "free text and structural scrub" pass.
 *
 * WHY THIS IS NOT (ONLY) A MASKING RULE
 * ------------------------------------
 * `getResourceSpecificMaskingRules()` had no `case` arm at all for Condition,
 * MedicationRequest, Procedure or CarePlan, so each got only the global layer,
 * and the global layer had no free-text rule. Observation, three lines away in
 * the same `switch`, DID have `{ note: remove }`. So the defect was never
 * uniform absence -- it was inconsistency between rule sets, and a fix that
 * adds the four missing `case` arms closes four holes and leaves the class
 * open for the fifth type someone adds.
 *
 * GLOBAL_FREE_TEXT_MASKING_RULES is the declared half of the fix and is worth
 * having: it is inspectable, diffable and testable. But `MaskingRule.field` is
 * a fixed dot-path, and prose appears at paths no finite list enumerates --
 * `stage[].summary.text`, `activity[].detail.description`, a CodeableConcept
 * inside a contained resource, an element a future FHIR release adds. So the
 * guarantee has to be structural or it is not a guarantee. Same two-layer
 * split, and same argument, as references and extensions before it.
 *
 * WHAT IS DELIBERATELY LEFT ALONE, AND WHY IT IS SHAPE AND NOT PATH
 * ----------------------------------------------------------------
 * Two element names are ambiguous, and in both cases the ambiguity is in the
 * VALUE or the SIBLINGS rather than in the path -- which is why this pass can
 * resolve them and a dot-path rule cannot:
 *
 *   - `text`: removed only when it is a STRING. An OBJECT `text` is a
 *     Narrative and belongs to the narrative policy, which may scrub rather
 *     than remove it.
 *   - `display`: removed unless the containing object is Coding-shaped, so
 *     `Reference.display` ("Tamar Cohen") goes and `Coding.display`
 *     ("Hemoglobin") stays.
 *   - `url`: removed only inside an Attachment-shaped object, so an
 *     `Extension.url` and a canonical `ValueSet.url` survive.
 *
 * Shapes are computed BEFORE any key on the object is removed, so removing
 * `title` cannot change whether the same object still looks like an Attachment
 * for the purpose of its `url`.
 *
 * KNOWN RESIDUAL: an Attachment that carries `url` and NOTHING else is
 * indistinguishable from a canonical URL by shape, so its `url` survives this
 * pass. That is what the declared `presentedForm.url`,
 * `content.attachment.url` and siblings in GLOBAL_ATTACHMENT_MASKING_RULES are
 * for: the paths where the shape is known in advance do not need to be
 * inferred. The two layers cover each other's residuals, which is the reason
 * for keeping both.
 */
export function scrubFreeText(node: unknown, seen: Set<unknown>, depth = 0): void {
  if (!node || typeof node !== 'object' || seen.has(node)) {
    return;
  }
  // Visited-once, never un-marked -- same contract as scrubExtensions:
  // deepClone preserves shared references, so a node reachable twice has
  // already been scrubbed, and this terminates on a cyclic graph.
  seen.add(node);

  if (Array.isArray(node)) {
    node.forEach(item => scrubFreeText(item, seen, depth + 1));
    return;
  }

  const record = node as MutableJson;

  // Shape decisions are taken over the ORIGINAL key set, before anything on
  // this object is removed.
  const isAttachment = ATTACHMENT_DISTINCTIVE_KEYS.some(key =>
    Object.prototype.hasOwnProperty.call(record, key)
  );
  const isCoding = CODING_DISTINCTIVE_KEYS.some(key =>
    Object.prototype.hasOwnProperty.call(record, key)
  );

  for (const key of Object.keys(record)) {
    const value = record[key];

    if (FREE_TEXT_ELEMENTS.includes(key as (typeof FREE_TEXT_ELEMENTS)[number])) {
      // A string `text` is CodeableConcept/Annotation/Dosage prose. An object
      // `text` is a Narrative: leave it to the narrative policy.
      if (typeof value === 'string') {
        record[key] = undefined;
        continue;
      }
    }

    if (key === 'display' && typeof value === 'string' && !isCoding) {
      record[key] = undefined;
      continue;
    }

    if (key === 'url' && typeof value === 'string' && isAttachment) {
      record[key] = undefined;
      continue;
    }

    // Attachment.data / Binary.data / Signature.data at ANY depth. The
    // declared GLOBAL_ATTACHMENT_MASKING_RULES name only the paths somebody
    // listed; with every R4 type servable, base64 blobs also sit at
    // Contract.legal[].contentAttachment, Provenance.signature,
    // Task.input[].valueAttachment and similar. The only other FHIR element
    // named `data` is SampledData.data (a string of decimal samples), which is
    // told apart by its mandatory `dimensions`/`origin` siblings and kept.
    if (
      key === 'data' &&
      typeof value === 'string' &&
      !Object.prototype.hasOwnProperty.call(record, 'dimensions') &&
      !Object.prototype.hasOwnProperty.call(record, 'origin')
    ) {
      record[key] = undefined;
      continue;
    }

    // A NESTED Narrative (`Composition.section[].text`, a contained
    // resource's `text`): the declared `text` rule only reaches the root. The
    // ROOT narrative stays with the narrative policy (depth 0).
    if (
      depth > 0 &&
      key === 'text' &&
      value !== null &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      Object.prototype.hasOwnProperty.call(value, 'div')
    ) {
      record[key] = undefined;
      continue;
    }

    scrubFreeText(value, seen, depth + 1);
  }
}
