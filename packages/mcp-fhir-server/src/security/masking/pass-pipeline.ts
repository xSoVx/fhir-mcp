import type { MaskingRule } from '../../types/phi-types.js';
import type { JsonObject } from '../json-types.js';
import { scrubExtensions } from './extension-pass.js';
import { scrubFreeText } from './free-text-pass.js';
import { maskIdShapedStrings } from './id-shaped-pass.js';
import { maskNested } from './nested-pass.js';
import { pseudonymiseLogicalIds, pseudonymiseReferences } from './reference-pass.js';
import { applyOwnRules } from './rule-application.js';
import { applySafeHarbor } from './safe-harbor-pass.js';
import { maskIdentifierShapes, stripBareReferences } from './structural-passes.js';
import type { MaskingContext } from './types.js';

/** What one `applyMasking()` call hands to each pass. */
export interface MaskingState {
  /** The deep clone being masked in place. */
  readonly root: JsonObject;
  /** `resourceType` of the INPUT resource ('' when absent); scope of the root `id` token. */
  readonly rootResourceType: string;
  /** The declared rules for the outer resource. */
  readonly rules: MaskingRule[];
  readonly ctx: MaskingContext;
}

export interface MaskingPass {
  readonly name: string;
  /** Omitted means always runs. */
  readonly enabled?: (ctx: MaskingContext) => boolean;
  readonly run: (state: MaskingState) => void;
}

/**
 * THE PASS ORDER. It is the engine's behaviour; do not reorder without
 * re-reading the reason beside each entry. Each pass takes a FRESH `seen` set.
 * Guarded by `masking-pass-order.test.ts`.
 *
 *   1. extensions           rebuild every extension to `{ url, extension }`
 *   2. bare-references      before identifier-shapes, so an Identifier inside a
 *                           bare Reference is deleted rather than tokenised and
 *                           left behind
 *   3. identifier-shapes    needs `display`/`value`/`system` still intact
 *   4. free-text            AFTER extensions, so Extension.url is never mistaken
 *                           for Attachment.url; AFTER the two structural passes,
 *                           whose shapes it would otherwise destroy
 *   5. references           re-identification: Reference.reference / fullUrl
 *   6. logical-ids          re-identification: Resource.id. The order between 5
 *                           and 6 does not matter (disjoint keys, one derivation),
 *                           but BOTH run before 8 and 9 so the declared
 *                           `{ subject: hash }` rules see an already-rewritten
 *                           Reference, and the `*` wildcard (which spares `id`)
 *                           only ever returns a token
 *   7. safe-harbor          only when the engine option is on
 *   8. nested               contained[] / Bundle.entry[].resource, by their own type
 *   9. rules                the declared rules for the outer resource
 *  10. id-shaped-strings    LAST on purpose: hashing rules and the identifier pass
 *                           must tokenise the REAL value, not a redaction marker
 */
export const MASKING_PASSES: readonly MaskingPass[] = [
  {
    name: 'extensions',
    run: s => scrubExtensions(s.root, new Set<unknown>(), s.ctx.maxNestingDepth)
  },
  { name: 'bare-references', run: s => stripBareReferences(s.root, new Set<unknown>()) },
  {
    name: 'identifier-shapes',
    run: s => maskIdentifierShapes(s.root, new Set<unknown>(), s.ctx.pseudonyms)
  },
  { name: 'free-text', run: s => scrubFreeText(s.root, new Set<unknown>()) },
  {
    name: 'references',
    run: s => pseudonymiseReferences(s.root, new Set<unknown>(), s.ctx.pseudonyms)
  },
  {
    name: 'logical-ids',
    run: s =>
      pseudonymiseLogicalIds(s.root, s.rootResourceType, s.ctx.pseudonyms, s.ctx.logicalIdPolicy)
  },
  {
    name: 'safe-harbor',
    enabled: ctx => ctx.safeHarbor,
    run: s => applySafeHarbor(s.root, new Set<unknown>())
  },
  { name: 'nested', run: s => maskNested(s.root, 0, new Set<unknown>(), s.ctx) },
  { name: 'rules', run: s => applyOwnRules(s.root, s.rules, s.ctx.pseudonyms) },
  { name: 'id-shaped-strings', run: s => maskIdShapedStrings(s.root, new Set<unknown>()) }
];

/** Names of the passes in execution order (the order test's reference). */
export const MASKING_PASS_ORDER: readonly string[] = MASKING_PASSES.map(pass => pass.name);

/** Run `passes` over `state`, skipping any whose `enabled` says no. */
export function runMaskingPasses(
  state: MaskingState,
  passes: readonly MaskingPass[] = MASKING_PASSES,
  onPass?: (name: string) => void
): void {
  for (const pass of passes) {
    if (pass.enabled && !pass.enabled(state.ctx)) continue;
    onPass?.(pass.name);
    pass.run(state);
  }
}
