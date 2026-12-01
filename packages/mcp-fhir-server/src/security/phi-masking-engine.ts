import crypto from 'crypto';
import type { JsonObject } from './json-types.js';
import { MaskingRule, LogicalIdPolicy } from '../types/phi-types.js';
import { deepClone } from './masking/deep-clone.js';
import { runMaskingPasses } from './masking/pass-pipeline.js';
import {
  DEFAULT_CACHE_MAX_ENTRIES,
  DEFAULT_CACHE_TTL_MS,
  PseudonymDeriver
} from './masking/pseudonym.js';
import { validateMasking } from './masking/rule-application.js';
import { DefaultNestedMaskingRuleResolver } from './masking/rule-resolution.js';
import type { MaskingContext, NestedMaskingRuleResolver } from './masking/types.js';

/**
 * PHI Masking Engine - the thin facade.
 *
 * The passes live in `./masking/`, one module and one rule table each; the
 * ORDER they run in is the table `MASKING_PASSES` in `masking/pass-pipeline.ts`
 * (recorded there, and pinned by `masking-pass-order.test.ts`). This file owns
 * only the options, the session key, and the per-call context.
 *
 * The public surface is unchanged and is re-exported from here so every
 * existing import path keeps working.
 */
export {
  PSEUDONYM_PREFIX,
  PSEUDONYM_TOKEN_LENGTH,
  PSEUDONYM_TOKEN_PATTERN
} from './masking/pseudonym.js';
export { DefaultNestedMaskingRuleResolver } from './masking/rule-resolution.js';
export type { NestedMaskingRuleResolver } from './masking/types.js';

export interface PHIMaskingEngineOptions {
  /**
   * 32 random bytes by default. Never persisted, never logged, never
   * serialised. Injectable so tests and golden-file corpora can pin a key and
   * get reproducible tokens.
   */
  sessionKey?: Buffer;
  ruleResolver?: NestedMaskingRuleResolver;
  cacheTtlMs?: number;
  cacheMaxEntries?: number;
  maxNestingDepth?: number;
  /**
   * How `Resource.id` is treated. Defaults to `'tokenize'`; see
   * `pseudonymiseLogicalIds()` for why removal is not the safer default.
   */
  logicalIdPolicy?: LogicalIdPolicy;
  /**
   * Where Safe Harbor de-identification is a goal: generalise every date to its
   * year and remove `deceased*` and `multipleBirth*`. Off by default; the
   * default output is pseudonymised, not de-identified (requirement 4.15).
   */
  safeHarbor?: boolean;
}

const DEFAULT_MAX_NESTING_DEPTH = 20;

/**
 * PHI Masking Engine
 * Applies various masking strategies to protect sensitive health information
 */
export class PHIMaskingEngine {
  /**
   * The per-session HMAC key and the pseudonym cache, behind one object held in
   * an ECMAScript private field (`#`), so neither is reachable from
   * `Object.keys`, `JSON.stringify`, spread or `util.inspect`. TypeScript's
   * `private` is erased at runtime and would leak the key into any accidental
   * serialisation of the engine.
   */
  #pseudonyms: PseudonymDeriver;

  private ruleResolver: NestedMaskingRuleResolver;
  private readonly cacheTtlMs: number;
  private readonly cacheMaxEntries: number;
  private readonly maxNestingDepth: number;
  private readonly logicalIdPolicy: LogicalIdPolicy;
  private readonly safeHarbor: boolean;
  private maskingOperations = 0;

  /** Accepts either an options bag or a bare session-key `Buffer`. */
  constructor(options: PHIMaskingEngineOptions | Buffer = {}) {
    const opts: PHIMaskingEngineOptions = Buffer.isBuffer(options)
      ? { sessionKey: options }
      : options;

    this.cacheTtlMs = opts.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
    this.cacheMaxEntries = opts.cacheMaxEntries ?? DEFAULT_CACHE_MAX_ENTRIES;
    this.#pseudonyms = new PseudonymDeriver(
      opts.sessionKey ?? crypto.randomBytes(32),
      this.cacheTtlMs,
      this.cacheMaxEntries
    );
    this.ruleResolver = opts.ruleResolver ?? new DefaultNestedMaskingRuleResolver();
    this.maxNestingDepth = opts.maxNestingDepth ?? DEFAULT_MAX_NESTING_DEPTH;
    // Anything unrecognised falls through to 'tokenize' -- the documented
    // default, not an accident of the `??`.
    this.logicalIdPolicy = opts.logicalIdPolicy === 'remove' ? 'remove' : 'tokenize';
    this.safeHarbor = opts.safeHarbor === true;
  }

  /** Inject a rule resolver (e.g. a classifier-backed one) after construction. */
  public setRuleResolver(resolver: NestedMaskingRuleResolver): void {
    if (!resolver || typeof resolver.getRulesFor !== 'function') {
      throw new Error('setRuleResolver requires an object with a getRulesFor(resource) method');
    }
    this.ruleResolver = resolver;
  }

  /**
   * Replace the session key and drop every pseudonym derived from the old one.
   *
   * Rotating without clearing would let a stale cache keep emitting tokens
   * from the previous key, silently restoring cross-session linkability.
   */
  public rotateSessionKey(newKey: Buffer = crypto.randomBytes(32)): void {
    if (!Buffer.isBuffer(newKey) || newKey.length === 0) {
      throw new Error('rotateSessionKey requires a non-empty Buffer');
    }
    this.#pseudonyms.rotateKey(newKey);
  }

  /**
   * Apply masking rules to a resource.
   *
   * Nested resources (`contained[]`, `Bundle.entry[].resource`) are classified
   * and masked by their OWN resourceType BEFORE the outer rules run. The passes
   * and their order are `MASKING_PASSES` in `masking/pass-pipeline.ts`.
   */
  public applyMasking<T>(resource: T, rules: MaskingRule[]): T {
    if (!resource || typeof resource !== 'object') {
      return resource;
    }

    // NOTE: the pre-fix code returned early when `rules.length === 0`. That is
    // no longer safe - a Bundle can carry zero outer rules and still contain
    // entries that need masking (finding 5).

    const maskedResource = deepClone(resource) as JsonObject;
    const rootType = (resource as JsonObject).resourceType;

    runMaskingPasses({
      root: maskedResource,
      rootResourceType: typeof rootType === 'string' ? rootType : '',
      rules,
      ctx: this.context()
    });

    this.maskingOperations++;
    return maskedResource as T;
  }

  /** What the passes may read; built per call so `setRuleResolver()` is honoured. */
  private context(): MaskingContext {
    return {
      pseudonyms: this.#pseudonyms,
      ruleResolver: this.ruleResolver,
      maxNestingDepth: this.maxNestingDepth,
      logicalIdPolicy: this.logicalIdPolicy,
      safeHarbor: this.safeHarbor
    };
  }

  /**
   * Validate that masking was applied correctly
   */
  public validateMasking(original: unknown, masked: unknown, rules: MaskingRule[]): {
    valid: boolean;
    violations: string[];
  } {
    return validateMasking(original, masked, rules);
  }

  /**
   * THE SINGLE DERIVATION POINT for every subject pseudonym (see
   * `masking/pseudonym.ts`).
   *
   * Public deliberately: lane H's inbound resolver (if it is built) needs to
   * derive the same token for the same `(type, id)` pair in order to translate a
   * token in a model's request back into a real read, and it must not
   * re-implement this. Note the inverse is NOT offered and cannot be: the
   * mapping lives only in the in-memory cache, under a key that is never
   * serialised.
   */
  public tokenForSubject(scope: string | undefined, id: string): string {
    return this.#pseudonyms.tokenForSubject(scope, id);
  }

  /** Clear the pseudonym cache. */
  public clearCache(): void {
    this.#pseudonyms.clearCache();
  }

  /**
   * Get masking engine statistics.
   *
   * Counts only. This must never expose cache keys (raw identifier values),
   * cache values (tokens), or the session key.
   */
  public getStats(): {
    cacheSize: number;
    cacheMaxEntries: number;
    cacheTtlMs: number;
    maxNestingDepth: number;
    totalMaskingOperations: number;
  } {
    return {
      cacheSize: this.#pseudonyms.cacheSize,
      cacheMaxEntries: this.cacheMaxEntries,
      cacheTtlMs: this.cacheTtlMs,
      maxNestingDepth: this.maxNestingDepth,
      totalMaskingOperations: this.maskingOperations
    };
  }

  /**
   * Belt and braces on top of the `#` fields: anything that serialises or
   * inspects the engine gets a safe summary, never key material or cache
   * contents.
   */
  public toJSON(): Record<string, unknown> {
    return {
      engine: 'PHIMaskingEngine',
      sessionKey: '[redacted]',
      hashCache: '[redacted]',
      ...this.getStats()
    };
  }

  public [Symbol.for('nodejs.util.inspect.custom')](): Record<string, unknown> {
    return this.toJSON();
  }
}
