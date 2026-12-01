import type { LogicalIdPolicy, MaskingRule } from '../../types/phi-types.js';
import type { JsonObject } from '../json-types.js';

/**
 * A mutable JSON object. Deliberately NOT `any`: the structural passes are
 * written against this, and the repo's lint baseline is a fixed warning count.
 */
export type MutableJson = Record<string, unknown>;

/**
 * Resolves the masking rules that apply to a NESTED resource, based on that
 * resource's own `resourceType`.
 *
 * Why this interface lives here (finding 5 / the classifier seam):
 * `PHIMaskingEngine` must classify `contained[]` and `Bundle.entry[].resource`
 * independently of the outer resource. The natural owner of that decision is
 * `PHIClassifier`, but it exposes no public rule-selection API today
 * (`getMaskingRules` is private, and the engine holds no classifier
 * reference). Rather than reach into another module's internals - or block on
 * a change to a file this lane does not own - the engine declares the seam it
 * needs and ships a conservative default. When the classifier grows a public
 * equivalent, inject it with `setRuleResolver()`; nothing here changes.
 */
export interface NestedMaskingRuleResolver {
  getRulesFor(resource: JsonObject | null | undefined): MaskingRule[];
}

/**
 * What a pass may ask of the pseudonym derivation. The derivation itself
 * (session key and cache) lives in `pseudonym.ts` and is never handed out.
 */
export interface PseudonymSource {
  /** HMAC token for an arbitrary value; consistent within one session key. */
  hashValue(value: unknown): string;
  /** THE single derivation point for every subject pseudonym. */
  tokenForSubject(scope: string | undefined, id: string): string;
  /** True if a string is already one of our tokens. Makes every pass idempotent. */
  isPseudonymToken(value: string): boolean;
}

/** Engine settings a pass may read, resolved once per `applyMasking()` call. */
export interface MaskingContext {
  readonly pseudonyms: PseudonymSource;
  readonly ruleResolver: NestedMaskingRuleResolver;
  readonly maxNestingDepth: number;
  readonly logicalIdPolicy: LogicalIdPolicy;
  readonly safeHarbor: boolean;
}
