import { isR4ResourceType } from '../../types/r4-resources.js';
import { AUDIT_BOOT_ID, hashIdentifier } from './key-chain.js';
import type { AuditEvent, AuditEventInput } from './types.js';

/*
 * Record shaping: everything that decides WHAT may appear in an audit record.
 * The field allow-lists, the pattern constraints (safeOperation, safeError,
 * safeUrl, safeCode, safeResourceType) and the metadata sanitiser live here.
 * Key material, seq/chain and the console sink are in their own modules.
 */

/**
 * Cap on the nesting audit metadata is walked to. Audit metadata is flat by
 * construction; an unbounded walk over caller-supplied structures is a
 * denial-of-service surface, and a cycle is a hang.
 */
const AUDIT_MAX_DEPTH = 4;

/** Cap on the length of any single string written to an audit record. */
const AUDIT_MAX_STRING = 200;

/**
 * THE ALLOWLIST: metadata keys that may be written to the audit log verbatim.
 *
 * Every entry here is an operational fact about the request -- who asked, what
 * they asked for by type, what the control decided, how long it took. None of
 * them is a field of a FHIR resource.
 *
 * Adding a key to this list is a privacy decision. The question to answer is
 * not "is this key useful" but "can a caller put a patient's data in it". If
 * the answer is yes or maybe, it belongs in AUDIT_HASHED_KEYS or nowhere.
 */
export const AUDIT_SAFE_KEYS: ReadonlySet<string> = new Set([
  // Who and which request.
  'userId',
  'sessionId',
  'traceId',
  'requestId',
  'ipAddress',
  'userAgent',

  // What was attempted, by class only.
  'operation',
  // `resourceType` is DELIBERATELY ABSENT from this list and must stay absent.
  // It is caller-controlled free text that reaches the audit stream with no
  // credentials, so it is CONSTRAINED rather than allowlisted -- see
  // safeResourceType(), which sanitizeMetadata() applies before this
  // allowlist is ever consulted. Putting the key back here would restore the
  // leak; if that branch is ever deleted instead, absence from this list means
  // the field is DROPPED, which is the correct direction to fail.
  'phiLevel',
  'accessGranted',
  'accessDenied',
  'stage',
  'reason',
  'denialReason',
  'errorName',
  'errorClass',
  'decision',
  // Why an ALLOWED request was flagged for review (a fixed code, never input).
  'flag',
  'bypass',
  'phiMaskingBypass',

  // Validation outcome, as classes rather than the offending input.
  'validationFailures',
  'failureCount',
  'failureClasses',
  'path',
  'field',
  'code',

  // Timing, counts and risk scoring.
  'timestamp',
  'accessTime',
  'hour',
  'duration',
  'processingTime',
  'riskLevel',
  'violationsDetected',
  'remainingRequests',
  'retryAfter',
  'resultCount',
  'suppressedCount',
  'resourceCount',
  'maskedFieldCount',
  'returned',
  'total',

  // Server lifecycle. Found by RUNNING the built server rather than by reading
  // it: startup emits an audit record describing its own configuration, and an
  // allowlist that had not been shown this record would have silently gutted
  // it. That is the allowlist's cost, and this is what paying it looks like --
  // once, visibly, by whoever adds the field.
  'phiMode',
  'auditEnabled',
  'securityFeaturesEnabled',
  'inputValidation',
  'rateLimiting',
  'securityHeaders',
  'healthcareCompliant',
  'phiAuthorization',
  'version',

  // Terminology operations: concept codes and canonical URLs, not PHI.
  'fhirVersion',
  'system',
  'url',
  // The raw `filter` string is free text and is NEVER written;
  // sanitizeMetadata converts it to these two derived facts.
  'hasFilter',
  'filterLength',
  'found'
]);

/**
 * Keys that name a DIRECT IDENTIFIER: hashed, not dropped.
 *
 * An audit trail that cannot say which record was touched is not much of an
 * audit trail (HIPAA 164.312(b) expects exactly that), so these keep their
 * correlating power and lose their content. A hashed id is emitted under
 * `<key>Hash` so no reader can mistake it for the raw value.
 */
export const AUDIT_HASHED_KEYS: ReadonlySet<string> = new Set([
  'resourceId',
  'id',
  'identifier',
  'patientId',
  'subjectId',
  'mrn',
  'reference'
]);

/** Operation: lower-case dotted identifier, at most 64 characters. */
const AUDIT_OPERATION_PATTERN = /^[a-z_]+(\.[a-z_]+)*$/;
const AUDIT_OPERATION_MAX = 64;
/** Placeholder for an operation that is not pattern-safe. */
export const OPERATION_UNKNOWN = '(unknown_tool)';

/** Error: a class-like token only; never a message. */
const AUDIT_ERROR_PATTERN = /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/;
/** Emitted when a producer passes an `error` that is not a class-like token. */
export const ERROR_UNRECOGNISED = 'UnknownError';

/** Correlation ids: a bounded token, so a caller cannot forge a record's shape. */
const AUDIT_TRACE_ID_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/;

/** Terminology value shapes. Anything else is replaced, not truncated. */
const AUDIT_URL_PATTERN = /^[A-Za-z][A-Za-z0-9+.-]{0,15}:[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]{1,180}$/;
const AUDIT_CODE_PATTERN = /^[A-Za-z0-9._:|-]{1,64}$/;
/** Emitted in place of a terminology value that fails its pattern. */
export const VALUE_UNRECOGNISED = '(invalid)';

/**
 * Emitted in place of a `resourceType` that is not a FHIR R4 resource type.
 *
 * Parenthesised and lower-case so it cannot collide with a real FHIR type name,
 * and so a reader can tell "we rejected what the caller sent" apart from "the
 * producer had nothing to send" (RESOURCE_TYPE_UNKNOWN).
 */
export const RESOURCE_TYPE_UNRECOGNISED = '(unrecognised)';

/** The producers' placeholder for "no resource type available". */
export const RESOURCE_TYPE_UNKNOWN = 'unknown';

/** Constrain `operation`; see AUDIT_OPERATION_PATTERN. */
export function safeOperation(value: unknown): string {
  return typeof value === 'string' &&
    value.length <= AUDIT_OPERATION_MAX &&
    AUDIT_OPERATION_PATTERN.test(value)
    ? value
    : OPERATION_UNKNOWN;
}

/** Constrain `error`; see AUDIT_ERROR_PATTERN. */
export function safeError(value: unknown): string {
  return typeof value === 'string' && AUDIT_ERROR_PATTERN.test(value)
    ? value
    : ERROR_UNRECOGNISED;
}

/** A caller-supplied traceId if it is token-shaped, else undefined (mint one). */
export function safeTraceId(value: unknown): string | undefined {
  return typeof value === 'string' && AUDIT_TRACE_ID_PATTERN.test(value) ? value : undefined;
}

/** userId / sessionId: bounded like every other audit string. */
export function boundId(value: unknown): string {
  return typeof value === 'string' ? boundString(value) : VALUE_UNRECOGNISED;
}

/** Constrain a terminology `url` or `system` to a URI-shaped token. */
export function safeUrl(value: unknown): string {
  return typeof value === 'string' && AUDIT_URL_PATTERN.test(value) ? value : VALUE_UNRECOGNISED;
}

/** Constrain a terminology `code` to a bounded code-shaped token. */
export function safeCode(value: unknown): string {
  return typeof value === 'string' && AUDIT_CODE_PATTERN.test(value) ? value : VALUE_UNRECOGNISED;
}

/**
 * Constrain `resourceType` to the vocabulary this server actually knows.
 *
 * WHAT WAS WRONG
 * --------------
 * `resourceType` was on AUDIT_SAFE_KEYS, so it was written verbatim -- at the
 * top level of the record AND again inside `metadata` (security-middleware.ts
 * auditSecurityDenial() populates both). A resourceType of
 * `"Patient000000018"` therefore appeared in plaintext twice in one audit
 * record, reached with no credentials, on a request that FAILED validation.
 * That is narrower than the `originalInput` leak it outlived -- one field, and
 * only on the rejection path -- but it is still attacker-controlled free text
 * written verbatim into the audit stream: a log-injection and PHI-smuggling
 * channel that happens to be spelled as a type name.
 *
 * WHY CONSTRAIN RATHER THAN HASH OR DROP
 * --------------------------------------
 * `id` and `params` were already handled correctly and differently, and the
 * difference is the DOMAIN of the field, not the field's importance:
 *
 *   - `id` has an OPEN domain (any string), so it is HASHED: the value cannot
 *     be checked against anything, but correlation is worth keeping.
 *   - `params` has UNBOUNDED content, so it is DROPPED: nothing about it can
 *     be salvaged safely.
 *   - `resourceType` has a CLOSED, KNOWN domain -- it is a FHIR type name --
 *     so a third option is available that is strictly better than either.
 *     Check it against the vocabulary and emit it only if it is a member.
 *
 * Hashing would be actively wrong here, and wrong in exactly the way finding A
 * was: a hash over a ~50-element domain is reversible by enumeration on sight,
 * so it would look protected while protecting nothing. Dropping would work but
 * costs the operational fact -- which resource CLASS was touched -- on every
 * record, including the overwhelming majority that are legitimate.
 *
 * An unrecognised type becomes RESOURCE_TYPE_UNRECOGNISED. That is the
 * allowlist's usual cost, paid the usual way: a resource type this server
 * genuinely starts supporting is invisible in the audit trail until it is added
 * to the R4 registry (types/r4-resources.ts) -- once, visibly, by whoever adds it -- rather than
 * every unrecognised string being published forever. Note the registry is
 * consulted with hasOwnProperty, not `in` or a truthy lookup: otherwise
 * `resourceType: "constructor"` would pass by inheriting from Object.
 */
export function safeResourceType(value: unknown): string {
  if (typeof value !== 'string' || value === '') return RESOURCE_TYPE_UNKNOWN;
  // The producers' own placeholder for "no type available" (fhir-tools.ts and
  // phi-authorization-engine.ts both pass it literally). Reserved so an
  // internal 'unknown' is not reported as a rejected caller value.
  if (value === RESOURCE_TYPE_UNKNOWN) return RESOURCE_TYPE_UNKNOWN;
  return isR4ResourceType(value) ? value : RESOURCE_TYPE_UNRECOGNISED;
}

/**
 * The CLASS of an error, for the `error` field of an audit record.
 *
 * Never `error.message`. A message is written by whoever threw, and in this
 * codebase that routinely means it quotes the resource: a forced throw during
 * a PHI authorization produced `error: "boom for patient <name> MRN <id>"` in
 * the audit stream. The class says what went wrong without saying who it
 * went wrong to.
 */
export function errorClass(error: unknown): string {
  if (error instanceof Error) {
    return error.name || error.constructor?.name || 'Error';
  }
  if (error === null || error === undefined) return 'UnknownError';
  if (typeof error === 'object') {
    return (error as { constructor?: { name?: string } }).constructor?.name ?? 'UnknownError';
  }
  return typeof error;
}

/**
 * Allowlisted keys hold codes, classes and enum values, not prose. A long
 * string in one means a caller put something unexpected into an expected
 * key; truncate rather than publish it whole.
 */
function boundString(value: string): string {
  return value.length > AUDIT_MAX_STRING
    ? `${value.substring(0, AUDIT_MAX_STRING)}...[truncated]`
    : value;
}

/**
 * Audit metadata key names come from this codebase, not from callers. This
 * is belt and braces for the day that stops being true: a key name is not
 * allowed to become a smuggling channel for a value.
 */
function safeKeyName(name: string): string {
  return /^[A-Za-z0-9_]{1,40}$/.test(name) ? name : '(unnamed)';
}

function generateTraceId(): string {
  return Math.random().toString(36).substring(2) + Date.now().toString(36);
}

/**
 * Shape a producer's event into the record that will be written, up to (not
 * including) `seq` and the chain link. Field order is the JSON field order of
 * the written record, so do not reorder the assignments.
 */
export function shapeAuditRecord(event: AuditEventInput): AuditEvent {
  const { traceId: suppliedTraceId, ...rest } = event;
  const auditEvent: AuditEvent = {
    ...rest,
    timestamp: new Date().toISOString(),
    traceId: safeTraceId(suppliedTraceId) ?? generateTraceId(),
    seq: 0,
    bootId: AUDIT_BOOT_ID
  };

  // `operation` can originate from a caller-supplied tool name. Anything that
  // is not a lower-case dotted identifier is replaced, not truncated.
  auditEvent.operation = safeOperation(auditEvent.operation);

  if (auditEvent.userId !== undefined) {
    auditEvent.userId = boundId(auditEvent.userId);
  }
  if (auditEvent.sessionId !== undefined) {
    auditEvent.sessionId = boundId(auditEvent.sessionId);
  }

  // Structural allowlist over metadata -- see sanitizeMetadata. What used to
  // be here was a keyword denylist, and it leaked.
  if (auditEvent.metadata) {
    auditEvent.metadata = sanitizeMetadata(auditEvent.metadata);
  }

  // A FHIR resource id is a direct identifier on the PHI path (fhir.read is
  // called with the caller's raw id). It was previously emitted verbatim as
  // a sibling of the redacted metadata. Replace it with a stable hash so the
  // audit trail stays correlatable without becoming a PHI store.
  if (auditEvent.resourceId !== undefined) {
    auditEvent.resourceIdHash = hashIdentifier(auditEvent.resourceId);
    delete auditEvent.resourceId;
  }

  // `resourceType` is caller-controlled on every tool entry point: the tool
  // handlers build their SecurityContext from the RAW args (fhir-tools.ts
  // handleSearch/handleRead/handleCreate/handleUpdate all read
  // `args.resourceType` before validation), so a record describing a
  // validation FAILURE is populated from the value that failed. Constrained
  // here, at the single choke point, rather than at the producers -- a
  // guarantee expressed once per call site is a guarantee missing from every
  // call site nobody got to, which is the defect shape this file already
  // documents twice.
  if (auditEvent.resourceType !== undefined) {
    auditEvent.resourceType = safeResourceType(auditEvent.resourceType);
  }

  // `error` is a failure CLASS, never a message: a thrown error routinely
  // quotes the resource that broke it. Producers pass
  // AuditLogger.errorClass(e). The bound below is only a blast-radius limit
  // for a producer not yet converted -- it cannot make a short PHI-bearing
  // message safe, which is why the contract lives at the producers.
  // Now enforced, not merely bounded: only a class-like token is accepted.
  // A message-shaped value (spaces, punctuation, anything quoting a resource)
  // is replaced by a fixed token rather than written.
  if (auditEvent.error !== undefined) {
    auditEvent.error = safeError(auditEvent.error);
  }

  return auditEvent;
}

/**
 * Structural allowlist over audit metadata.
 *
 * What was here before was a keyword DENYLIST --
 * `token|authorization|password|secret|ssn|birthdate` -- applied to the top
 * level of `metadata` only. Both halves of that were wrong, and both were
 * observed leaking in a live run against a real FHIR server:
 *
 *   - It is a denylist. A `fhir.search` on Patient wrote given and family
 *     names and a nine-digit national ID into the log in clear text, because
 *     `name`, `identifier` and `id` were not on the list. `birthdate` WAS
 *     redacted, which is precisely what made the control look like it was
 *     working. Adding the three missing keys moves the next miss rather than
 *     removing it: the set of PHI-bearing key names in FHIR is not
 *     enumerable, and callers nest arbitrary resource fragments here.
 *   - It was shallow. Anything one level down was never inspected at all.
 *
 * An allowlist inverts the failure mode. A key nobody anticipated is dropped
 * instead of published, which is the only direction a data-loss-prevention
 * control is allowed to fail in. The cost is that a genuinely useful new
 * field is silently missing until someone adds it to AUDIT_SAFE_KEYS -- paid
 * once, visibly, by whoever adds the field, instead of continuously and
 * invisibly by patients.
 */
function sanitizeMetadata(
  data: Record<string, unknown>,
  depth: number = 0
): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  const dropped: string[] = [];

  for (const [key, value] of Object.entries(data)) {
    // Constrained, not allowlisted. This is the SECOND of the two places the
    // raw resourceType reached an audit record; the first is in shapeAuditRecord().
    if (key === 'resourceType') {
      clean.resourceType = safeResourceType(value);
      continue;
    }

    // Free-text filter: record that one was supplied and how long, never it.
    if (key === 'filter') {
      if (typeof value === 'string' && value !== '') {
        clean.hasFilter = true;
        clean.filterLength = Math.min(value.length, 10000);
      } else {
        clean.hasFilter = false;
        clean.filterLength = 0;
      }
      continue;
    }

    if (key === 'url' || key === 'system') {
      clean[key] = safeUrl(value);
      continue;
    }
    if (key === 'code') {
      clean[key] = safeCode(value);
      continue;
    }

    if (AUDIT_HASHED_KEYS.has(key)) {
      if (typeof value === 'string') {
        clean[`${key}Hash`] = hashIdentifier(value);
      } else if (value !== undefined && value !== null) {
        // An identifier that is not a string is not something this function
        // can hash without guessing. Drop it.
        dropped.push(key);
      }
      continue;
    }

    if (!AUDIT_SAFE_KEYS.has(key)) {
      dropped.push(key);
      continue;
    }

    clean[key] = sanitizeValue(value, depth);
  }

  // Record THAT something was withheld. An audit record that silently
  // shrinks is indistinguishable from one that was never populated, and a
  // reviewer needs to be able to tell those apart.
  if (depth === 0 && dropped.length > 0) {
    clean.redactedFields = dropped.map((name) => safeKeyName(name));
  }

  return clean;
}

/**
 * Sanitize a value belonging to an allowlisted key.
 *
 * Structures are re-entered under the same allowlist, so an allowlisted
 * container cannot smuggle a denied key through its children.
 */
function sanitizeValue(value: unknown, depth: number): unknown {
  if (value === null || value === undefined) return value;

  if (value instanceof Date) return value.toISOString();

  if (Array.isArray(value)) {
    if (depth >= AUDIT_MAX_DEPTH) return '[depth-capped]';
    return value.map((item) => sanitizeValue(item, depth + 1));
  }

  if (typeof value === 'object') {
    if (depth >= AUDIT_MAX_DEPTH) return '[depth-capped]';
    return sanitizeMetadata(value as Record<string, unknown>, depth + 1);
  }

  if (typeof value === 'string') return boundString(value);

  return value;
}
