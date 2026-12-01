/**
 * SSE session bookkeeping and token identity for the HTTP transport (task 7.3).
 *
 * Pure and dependency-free so it can be tested without a socket. Nothing here
 * logs, and no value derived from a token (fingerprint included) is ever put
 * into an error message.
 *
 * - `SessionRegistry` caps sessions in total and per owner, closes idle
 *   sessions, and only returns a session to a caller whose token fingerprint
 *   equals the one recorded when the session was opened (Requirements 5.15, 5.16).
 * - Token and fingerprint comparison uses `sha256` digests and
 *   `timingSafeEqual`, so neither the value nor its length is probeable
 *   (Requirement 5.17).
 * - `createTokenAuthenticator` maps each configured token to its own
 *   Principal (Requirement 5.19).
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import type { ServicePrincipal } from './security/identity.js';

export const DEFAULT_MAX_SESSIONS_TOTAL = 100;
export const DEFAULT_MAX_SESSIONS_PER_PRINCIPAL = 10;
export const DEFAULT_SESSION_IDLE_TIMEOUT_MS = 30 * 60 * 1000;
/** Interval of the `: keep-alive` SSE comment. */
export const SSE_KEEP_ALIVE_INTERVAL_MS = 25 * 1000;
/** Fingerprint used when the bridge is deliberately open (no AUTH_TOKEN). */
export const OPEN_BRIDGE_FINGERPRINT = fingerprintToken('');

/** Hex sha256 of a token. A fixed 64-character string whatever the token length. */
export function fingerprintToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

/** Constant-time comparison of two fingerprints (equal-length sha256 digests). */
export function fingerprintsEqual(a: string, b: string): boolean {
  const left = createHash('sha256').update(a, 'utf8').digest();
  const right = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(left, right);
}

export interface TokenEntry {
  token: string;
  principal?: ServicePrincipal;
}

export interface TokenAuthResult {
  allowed: boolean;
  principal?: ServicePrincipal;
  /** sha256 hex of the verified token; only present when `allowed`. */
  fingerprint?: string;
}

/**
 * Build a token verifier. The presented token is hashed once and compared with
 * the digest of EVERY configured token, with no early exit, so timing does not
 * reveal which entry (if any) matched or how long a token is.
 */
export function createTokenAuthenticator(
  entries: readonly TokenEntry[]
): (authorizationHeader: string | undefined) => TokenAuthResult {
  const digests = entries.map((e) => ({
    digest: createHash('sha256').update(e.token, 'utf8').digest(),
    fingerprint: fingerprintToken(e.token),
    principal: e.principal
  }));

  return (authorizationHeader) => {
    if (digests.length === 0) {
      // Deliberately open bridge: allowed, but unverified, so no principal.
      return { allowed: true, fingerprint: OPEN_BRIDGE_FINGERPRINT };
    }
    if (typeof authorizationHeader !== 'string' || !authorizationHeader.startsWith('Bearer ')) {
      return { allowed: false };
    }
    const presented = createHash('sha256')
      .update(authorizationHeader.substring(7), 'utf8')
      .digest();
    let match: (typeof digests)[number] | undefined;
    for (const d of digests) {
      if (timingSafeEqual(presented, d.digest) && match === undefined) {
        match = d;
      }
    }
    return match
      ? { allowed: true, principal: match.principal, fingerprint: match.fingerprint }
      : { allowed: false };
  };
}

/** Thrown when a new session would exceed a cap. The listener maps it to 503. */
export class SessionLimitError extends Error {
  constructor(readonly reason: 'total' | 'owner') {
    super('session limit reached');
    this.name = 'SessionLimitError';
  }
}

export interface SessionRegistryOptions<T> {
  maxTotal: number;
  maxPerOwner: number;
  idleTimeoutMs: number;
  /** Injectable clock (ms). */
  now?: () => number;
  /** Called for each session removed by `expireIdle()`. Must not throw. */
  onExpire?: (record: SessionRecord<T>) => void;
}

export interface SessionRecord<T> {
  readonly sessionId: string;
  /** Principal id when one is bound, otherwise a token-fingerprint key. */
  readonly ownerKey: string;
  readonly fingerprint: string;
  readonly createdAt: number;
  lastSeenAt: number;
  readonly value: T;
}

export type AdmitResult = { ok: true } | { ok: false; reason: 'total' | 'owner' | 'duplicate' };

export class SessionRegistry<T> {
  private readonly sessions = new Map<string, SessionRecord<T>>();
  private readonly perOwner = new Map<string, number>();
  private readonly now: () => number;

  constructor(private readonly options: SessionRegistryOptions<T>) {
    this.now = options.now ?? Date.now;
  }

  get size(): number {
    return this.sessions.size;
  }

  countFor(ownerKey: string): number {
    return this.perOwner.get(ownerKey) ?? 0;
  }

  /** Admit a new session unless a cap would be exceeded. Idle sessions are swept first. */
  admit(sessionId: string, ownerKey: string, fingerprint: string, value: T): AdmitResult {
    this.expireIdle();
    if (this.sessions.has(sessionId)) {
      return { ok: false, reason: 'duplicate' };
    }
    if (this.sessions.size >= this.options.maxTotal) {
      return { ok: false, reason: 'total' };
    }
    if (this.countFor(ownerKey) >= this.options.maxPerOwner) {
      return { ok: false, reason: 'owner' };
    }
    const at = this.now();
    this.sessions.set(sessionId, {
      sessionId,
      ownerKey,
      fingerprint,
      createdAt: at,
      lastSeenAt: at,
      value
    });
    this.perOwner.set(ownerKey, this.countFor(ownerKey) + 1);
    return { ok: true };
  }

  /**
   * Return the session value only when `fingerprint` equals the one recorded at
   * open. Unknown, expired and foreign sessions are indistinguishable
   * (`undefined`), so the registry is not an oracle for session ids.
   */
  lookup(sessionId: string, fingerprint: string | undefined): T | undefined {
    const record = this.sessions.get(sessionId);
    if (!record || typeof fingerprint !== 'string') {
      return undefined;
    }
    if (this.now() - record.lastSeenAt > this.options.idleTimeoutMs) {
      return undefined;
    }
    if (!fingerprintsEqual(record.fingerprint, fingerprint)) {
      return undefined;
    }
    record.lastSeenAt = this.now();
    return record.value;
  }

  remove(sessionId: string): boolean {
    const record = this.sessions.get(sessionId);
    if (!record) {
      return false;
    }
    this.sessions.delete(sessionId);
    const left = this.countFor(record.ownerKey) - 1;
    if (left > 0) {
      this.perOwner.set(record.ownerKey, left);
    } else {
      this.perOwner.delete(record.ownerKey);
    }
    return true;
  }

  /** Remove and report every session idle for longer than the timeout. */
  expireIdle(): SessionRecord<T>[] {
    const cutoff = this.now() - this.options.idleTimeoutMs;
    const expired: SessionRecord<T>[] = [];
    for (const record of this.sessions.values()) {
      if (record.lastSeenAt < cutoff) {
        expired.push(record);
      }
    }
    for (const record of expired) {
      this.remove(record.sessionId);
      try {
        this.options.onExpire?.(record);
      } catch {
        // closing one session must not stop the sweep
      }
    }
    return expired;
  }

  values(): T[] {
    return [...this.sessions.values()].map((r) => r.value);
  }
}
