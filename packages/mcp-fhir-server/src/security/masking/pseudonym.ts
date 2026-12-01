import crypto from 'crypto';
import type { PseudonymSource } from './types.js';

/**
 * Pseudonym token format.
 *
 * Tokens are deliberately prefixed so a human or a downstream system can tell
 * at a glance that the value is NOT a real identifier. Never widen this
 * pattern without re-reading finding 4.
 */
export const PSEUDONYM_PREFIX = 'PT_';
export const PSEUDONYM_TOKEN_LENGTH = 12;
export const PSEUDONYM_TOKEN_PATTERN = /^PT_[A-Za-z0-9_-]{12}$/;

/**
 * Namespace prefix for the logical-id / reference token space.
 *
 * Load-bearing. Without it, a `Patient.identifier[].value` of `"000000026"`
 * and a `Patient/000000026` reference would hash to the same token and assert
 * a link between a national ID and a server row id that does not exist. The
 * prefix keeps the two token spaces disjoint while both still flow through
 * `hashValue`, and therefore through the one session key and the one cache.
 */
export const LOGICAL_ID_NAMESPACE = 'fhir-logical-id:';

/**
 * Scope used for FRAGMENT identifiers - a contained resource's own `id` and
 * the `#id` references that point at it.
 *
 * This is not a special case bolted on; it is what FHIR already says. A
 * contained resource's `id` is a document-local fragment identifier, never a
 * server-assigned logical id, and is only ever cited as `#id`. Putting both
 * sides of that pair in one scope means `contained[0].id` and
 * `subject.reference = '#p1'` tokenise to the SAME value with no fragment
 * resolution pass, so intra-document resolution survives masking.
 *
 * Keeping it SEPARATE from the `Type/id` scope matters too: a contained
 * `Patient` with `id: 'p1'` and a server `Patient/p1` are different things,
 * and collapsing them would assert a link that does not exist.
 */
export const FRAGMENT_SCOPE = '#fragment';

/** Scope for `urn:uuid:` / `urn:oid:` references, which are Bundle-local. */
export const URN_SCOPE = '#urn';

export const DEFAULT_CACHE_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
export const DEFAULT_CACHE_MAX_ENTRIES = 50_000;

interface HashCacheEntry {
  token: string;
  ts: number;
}

/**
 * Pseudonym / token derivation: the per-session HMAC key and the bounded cache.
 *
 * Both are ECMAScript private fields (`#`) rather than TypeScript `private`,
 * so they are genuinely unreachable from `Object.keys`, `JSON.stringify`,
 * spread and `util.inspect`. TypeScript's `private` is erased at runtime and
 * would leak the key into any accidental serialisation. The engine holds this
 * object in a `#` field of its own, so it is not reachable from outside either.
 */
export class PseudonymDeriver implements PseudonymSource {
  /** Per-session HMAC key. Never persisted, never logged, never serialised. */
  #sessionKey: Buffer;

  /**
   * Maps raw identifier value -> pseudonym token. This cache holds REAL PHI
   * values (finding 8), so it is an ECMAScript private field too, is bounded
   * by size and age, lives only in memory, and is never written to disk or
   * included in any serialisation.
   */
  #hashCache = new Map<string, HashCacheEntry>();

  constructor(
    sessionKey: Buffer,
    private readonly cacheTtlMs: number,
    private readonly cacheMaxEntries: number
  ) {
    this.#sessionKey = sessionKey;
  }

  /**
   * Replace the session key and drop every pseudonym derived from the old one.
   *
   * Rotating without clearing would let a stale cache keep emitting tokens
   * from the previous key, silently restoring cross-session linkability.
   */
  public rotateKey(newKey: Buffer): void {
    this.#sessionKey = newKey;
    this.#hashCache.clear();
  }

  /** Clear the pseudonym cache. */
  public clearCache(): void {
    this.#hashCache.clear();
  }

  /** Entry count only; never the keys (raw identifiers) or values (tokens). */
  public get cacheSize(): number {
    return this.#hashCache.size;
  }

  /**
   * Derive a pseudonym token for a value.
   *
   * HMAC-SHA256 under a per-session key, not a bare digest (finding 4). A bare
   * `sha256(value)` is invertible for any low-entropy identifier: the valid
   * Israeli ID space is ~10^8 once the check digit is accounted for, so a
   * complete rainbow table is seconds of GPU time and fits on disk. Keying the
   * digest removes that attack, and making the key per-session also destroys
   * cross-session and cross-tenant linkability - two exports months apart no
   * longer share a mapping. Consistency WITHIN a session is preserved on
   * purpose, so a model can still join a subject across resources.
   */
  public hashValue(value: unknown): string {
    const stringValue = typeof value === 'string' ? value : JSON.stringify(value);
    const now = Date.now();

    const cached = this.#hashCache.get(stringValue);
    if (cached) {
      if (now - cached.ts < this.cacheTtlMs) {
        return cached.token;
      }
      this.#hashCache.delete(stringValue);
    }

    const digest = crypto
      .createHmac('sha256', this.#sessionKey)
      .update(stringValue)
      .digest('base64url')
      .slice(0, PSEUDONYM_TOKEN_LENGTH);

    const token = PSEUDONYM_PREFIX + digest;

    this.cacheSet(stringValue, token, now);

    return token;
  }

  /**
   * THE SINGLE DERIVATION POINT for every subject pseudonym.
   *
   * @param scope The namespace the id lives in: a FHIR resource type name for
   *   a server-assigned logical id, or one of the `#`-prefixed internal scopes
   *   for fragment and urn identifiers. An unknown scope is normalised to the
   *   empty string rather than guessed at.
   * @param id The raw logical id.
   * @returns A `PT_`-prefixed token, stable within the session and
   *   unreproducible outside it.
   *
   * The inverse is NOT offered and cannot be: the mapping lives only in the
   * in-memory `#hashCache`, under a key that is never serialised.
   */
  public tokenForSubject(scope: string | undefined, id: string): string {
    const normalisedScope = typeof scope === 'string' ? scope : '';
    return this.hashValue(`${LOGICAL_ID_NAMESPACE}${normalisedScope}/${id}`);
  }

  /** True if a string is already one of our tokens. Makes every pass idempotent. */
  public isPseudonymToken(value: string): boolean {
    return PSEUDONYM_TOKEN_PATTERN.test(value);
  }

  /**
   * Insert into the bounded cache, evicting by age first and then by insertion
   * order.
   *
   * Entry timestamps are set once at insertion and never refreshed, so Map
   * insertion order is age order - the first key is always the oldest.
   */
  private cacheSet(key: string, token: string, now: number): void {
    if (this.#hashCache.size >= this.cacheMaxEntries) {
      // Because insertion order IS age order, the cache can only contain an
      // expired entry if its FIRST entry is expired. That check is O(1), so a
      // full cache does not pay for a scan on every insert.
      const first = this.#hashCache.entries().next();
      if (!first.done && now - first.value[1].ts >= this.cacheTtlMs) {
        this.evictExpired(now);
      }
    }

    while (this.#hashCache.size >= this.cacheMaxEntries) {
      const oldest = this.#hashCache.keys().next();
      if (oldest.done) break;
      this.#hashCache.delete(oldest.value);
    }

    this.#hashCache.set(key, { token, ts: now });
  }

  /**
   * Drop every entry older than the TTL. Stops at the first live entry - age
   * order again - so this costs only what it actually evicts.
   */
  private evictExpired(now: number): void {
    for (const [key, entry] of this.#hashCache) {
      if (now - entry.ts < this.cacheTtlMs) {
        break;
      }
      this.#hashCache.delete(key);
    }
  }

  /** Belt and braces: never expose key material or cache contents. */
  public toJSON(): Record<string, unknown> {
    return { pseudonyms: '[redacted]', cacheSize: this.#hashCache.size };
  }

  public [Symbol.for('nodejs.util.inspect.custom')](): Record<string, unknown> {
    return this.toJSON();
  }
}
