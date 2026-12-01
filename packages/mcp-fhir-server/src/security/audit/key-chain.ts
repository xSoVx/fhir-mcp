import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import type { AuditEvent } from './types.js';

/*
 * Key and chain handling for the audit stream: the identifier-hash key, the
 * per-process bootId, the monotonic `seq` and the optional HMAC chain. All of
 * this is process-wide state, deliberately kept in this ONE module so every
 * AuditLogger instance shares it (seq must be gapless across instances).
 */

/**
 * Per-process key for audit identifier hashing.
 *
 * WHY A KEY AT ALL
 * ----------------
 * What was here was `sha256(value).substring(0, 16)` under a docstring
 * claiming it was "not a reversible identifier on its own". That claim was
 * false, and its falsity was demonstrated rather than argued: a live patient id
 * was recovered from an audit line by direct comparison, because the logged
 * `<16-hex-prefix>` IS `sha256('000000018')[0..15]`. An unkeyed digest of a
 * low-entropy identifier is an ENCODING of that identifier, not a protection of
 * it -- the Israeli national ID space is ~10^8 once the check digit is
 * accounted for, so the complete table is minutes of GPU time.
 *
 * This repo already knew that. `tests/fixtures/canary.ts` computes the
 * byte-identical value, names it LEGACY_UNSALTED_SHA256, and documents it as
 * "equivalent to publishing the ID". Two parts of one codebase held opposite
 * beliefs about the same expression, and the comment is what let the wrong one
 * survive review -- which is why the docstring below now states the property
 * the code actually has, and no more than that.
 *
 * The construction is now HMAC-SHA256, which is what
 * `PHIMaskingEngine.hashValue()` already does for pseudonym tokens. That part
 * is reuse rather than reinvention.
 *
 * THE KEY IS DELIBERATELY NOT PHIMaskingEngine's SESSION KEY
 * ---------------------------------------------------------
 * Sharing it is tempting, and the argument for it is real: an auditor holding a
 * masked export and an audit line could then join them on subject identity,
 * since both tokens would derive from one secret. It is still the wrong choice,
 * for three reasons that all reduce to the two streams having different
 * LIFETIMES:
 *
 *   1. RETENTION. The masking key is ephemeral on purpose -- fresh random bytes
 *      per construction, never persisted, rotatable, precisely so that two
 *      exports months apart share no mapping (see hashValue()). Audit records
 *      are retained for years (HIPAA 164.316(b)(2) says six) and are the one
 *      artefact expected to stay correlatable across that whole window. A key
 *      whose lifetime is one process cannot serve a record whose lifetime is
 *      six years: every restart would emit a different hash for the same
 *      patient, and the trail would lose exactly the correlating power
 *      AUDIT_HASHED_KEYS exists to preserve.
 *   2. ROTATION COUPLING. `rotateSessionKey()` clears the pseudonym cache.
 *      That is correct for masking and silent corruption for auditing: a
 *      rotation mid-run would re-key the audit stream in place, so one log file
 *      would hold two different hashes for one patient with nothing recording
 *      that the scheme changed underneath it. Misleading a reviewer is worse
 *      than telling them less.
 *   3. BLAST RADIUS. Audit logs are shipped off-box, to a SIEM with a different
 *      operator and a different threat model; masked resources go to a model.
 *      One key for both means a compromise of either context de-anonymises both
 *      streams at once.
 *
 * The correlation argument also has a better answer than key-sharing.
 * `traceId` is already on every record, already per-request, and is the correct
 * join key between an audit line and the response it describes. Joining the two
 * streams on SUBJECT identity is a re-identification capability, not a feature
 * to design for.
 *
 * DURABILITY, AND WHY THE DEFAULT IS STILL RANDOM
 * ----------------------------------------------
 * Set AUDIT_HASH_KEY (>= 32 bytes, hex or base64) to make hashes stable across
 * restarts, which is what a deployment that actually reviews its audit trail
 * wants. Unset, the key is random per process, so correlation is scoped to one
 * process lifetime. That is a loss of UTILITY and not of SAFETY -- an ephemeral
 * key is still non-invertible -- so it is the right direction for the default to
 * fail, and there is deliberately no startup requirement to supply one.
 */
let auditHashKey: Buffer | undefined;

/** Minimum accepted audit key length, and the size of a minted one. */
const AUDIT_HASH_KEY_MIN_BYTES = 32;

/** Resolve AUDIT_HASH_KEY, or mint an ephemeral key. See the block above. */
function resolveAuditHashKey(): Buffer {
  if (auditHashKey !== undefined) return auditHashKey;

  const configured = decodeConfiguredKey('AUDIT_HASH_KEY');
  auditHashKey = configured ?? randomBytes(AUDIT_HASH_KEY_MIN_BYTES);
  return auditHashKey;
}

/**
 * Decode a key from an environment variable (hex or base64), or return
 * undefined when unset. A key too short to be worth having is REJECTED, not
 * stretched: silently accepting a four-byte secret would put a brute-forceable
 * value behind a config option whose name reads as though it had secured
 * something. The message names the variable and never the value.
 */
function decodeConfiguredKey(envName: string): Buffer | undefined {
  const configured = process.env[envName];
  if (configured === undefined || configured === '') return undefined;
  const looksHex = /^[0-9a-fA-F]+$/.test(configured) && configured.length % 2 === 0;
  const decoded = looksHex ? Buffer.from(configured, 'hex') : Buffer.from(configured, 'base64');
  if (decoded.length < AUDIT_HASH_KEY_MIN_BYTES) {
    throw new Error(
      `${envName} must decode to at least ${AUDIT_HASH_KEY_MIN_BYTES} bytes (hex or base64)`
    );
  }
  return decoded;
}

/** Per-process boot identifier, minted once. Lets a reader tell restarts apart. */
export const AUDIT_BOOT_ID = randomUUID();

/** Process-wide monotonic record counter. A gap in `seq` within a bootId means a record is missing. */
let auditSeq = 0;

/** HMAC chain state: the previous record's chain value (seeded with the bootId). */
let auditChainPrev: string = AUDIT_BOOT_ID;

/** Optional chain key (AUDIT_CHAIN_KEY, >= 32 bytes). Undefined = no chain. */
let auditChainKey: Buffer | undefined;

/**
 * Resolve both keys eagerly so a bad key is a startup failure, not a surprise
 * at the first PHI read. Throws; the message names the variable, never its
 * value.
 */
export function initAuditKeys(): void {
  resolveAuditHashKey();
  auditChainKey = decodeConfiguredKey('AUDIT_CHAIN_KEY');
}

/**
 * Assign `seq` and, when AUDIT_CHAIN_KEY is configured, the chain link over the
 * finished record. Both happen in one synchronous block so concurrent callers
 * cannot interleave them.
 */
export function assignSequenceAndChain(auditEvent: AuditEvent): void {
  auditEvent.seq = ++auditSeq;
  if (auditChainKey !== undefined) {
    auditEvent.hmacChain = createHmac('sha256', auditChainKey)
      .update(auditChainPrev)
      .update('\n')
      .update(JSON.stringify(auditEvent))
      .digest('base64url');
    auditChainPrev = auditEvent.hmacChain;
  }
}

/**
 * Prefix on every audit identifier hash.
 *
 * Distinct from PHIMaskingEngine's `PT_` on purpose. The two token namespaces
 * come from DIFFERENT KEYS and must never be joined, so a reader needs to tell
 * at a glance which namespace a token belongs to -- otherwise `AH_x` failing to
 * match `PT_y` reads as "two different patients" when it actually means "two
 * different keys".
 */
export const AUDIT_HASH_PREFIX = 'AH_';

/** Digest characters kept after the prefix. 16 base64url chars is ~96 bits. */
const AUDIT_HASH_LENGTH = 16;

/**
 * Shape of an audit identifier hash, for gates and log consumers.
 *
 * Exported so an assertion does not have to re-derive the regex at a call site
 * where it would drift away from the producer.
 */
export const AUDIT_HASH_PATTERN = /^AH_[A-Za-z0-9_-]{16}$/;

/**
 * KEYED one-way hash of a direct identifier, for correlation without
 * exposure.
 *
 * HMAC-SHA256 under the process audit key (see the AUDIT_HASH_KEY block
 * above, which also records why that key is not PHIMaskingEngine's),
 * truncated to AUDIT_HASH_LENGTH base64url characters and prefixed `AH_`.
 *
 * The truncation bounds log size; it is NOT what provides the security
 * property. The KEY is. Stating it that way round matters, because the
 * previous docstring credited the truncation -- "truncated to 16 hex chars:
 * ... not a reversible identifier on its own" -- and that sentence is how a
 * plainly invertible construction survived review for as long as it did. An
 * unkeyed digest is invertible by enumeration at ANY truncation; a shorter
 * prefix makes it more collision-prone, not less reversible.
 *
 * Do not "simplify" this back to a bare digest. A regression test asserts the
 * output is not `sha256(value).substring(0, 16)`.
 */
export function hashIdentifier(value: string): string {
  if (value === '') return 'empty';
  const digest = createHmac('sha256', resolveAuditHashKey())
    .update(value)
    .digest('base64url')
    .slice(0, AUDIT_HASH_LENGTH);
  return AUDIT_HASH_PREFIX + digest;
}

/**
 * Replace the process audit hash key.
 *
 * Mirrors `PHIMaskingEngine.rotateSessionKey()`. There is no cache to clear
 * here because hashIdentifier is pure, but note what rotation costs a reader:
 * one log file would then hold two hashes for one subject. A rotation belongs
 * at a log boundary, not in the middle of one.
 */
export function rotateHashKey(newKey: Buffer = randomBytes(AUDIT_HASH_KEY_MIN_BYTES)): void {
  if (!Buffer.isBuffer(newKey) || newKey.length < AUDIT_HASH_KEY_MIN_BYTES) {
    throw new Error(
      `rotateHashKey requires a Buffer of at least ${AUDIT_HASH_KEY_MIN_BYTES} bytes`
    );
  }
  auditHashKey = newKey;
}
