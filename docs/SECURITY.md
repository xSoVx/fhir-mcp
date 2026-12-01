# FHIR-MCP Security Guide

Security guidance for deploying FHIR-MCP, covering what the PHI protection layer actually does on the `integration/phase2` branch, what it does not do, and what is still open.

> **Read this first.** Every claim below has been checked against the source on this branch; claims that could not be verified are marked as such. A live audit against a real FHIR server found four security issues: three are fixed, one is an undecided design question. Do not treat this document as a compliance attestation.

## Threat model and scope

FHIR-MCP sits between an LLM client and a FHIR server. Its job is to ensure that what reaches the model is **pseudonymised** according to policy (it is not de-identified; see [HIPAA considerations](#hipaa-considerations)), and that every access attempt is recorded. It is not an authorization server, not a FHIR façade with its own access policy engine, and not a substitute for controls on the upstream FHIR server.

### Upstream data flow

- `fhir.create` and `fhir.update` send the resource body you supply to the **configured upstream FHIR server** (`FHIR_BASE_URL`), and `FHIR_TOKEN` is sent with the request. Masking applies to what is returned to the client; it does not alter what is written upstream. A caller with the `system/*.write` grant can therefore write data to that server.
- Reads and searches send the query to the same upstream. Terminology calls go to `TERMINOLOGY_BASE_URL`.
- The built-in defaults are public demo servers (HAPI and the HL7 terminology service). The server refuses to start with `FHIR_BASE_URL` unset unless `FHIR_ALLOW_PUBLIC_DEMO=true`, and refuses to start when `FHIR_TOKEN` or `TERMINOLOGY_TOKEN` is set while the matching base URL is the built-in default. Never send real patient data to a public demo server.
- Base URLs must parse as `http:` or `https:` without embedded credentials. `http:` to a non-loopback host needs `ALLOW_INSECURE_UPSTREAM=true`.
- A Principal can read every patient the upstream credentials expose (see [Configuring a principal](#configuring-a-principal)). Bound that exposure with the upstream credentials, not with the scope strings.

```
┌──────────────────────────────────────────────────────────────┐
│ Layer                          │ Implemented on this branch   │
├──────────────────────────────────────────────────────────────┤
│ 1. Network (HTTPS/TLS)         │ Deploy behind a TLS proxy    │
│ 2. Input validation            │ zod schemas, allowlisted     │
│ 3. Rate limiting               │ Yes — six buckets, see below │
│ 4. Caller identity             │ Static service principal     │
│ 5. Authorization (PHI)         │ Fail-closed engine           │
│ 6. Masking (pseudonymisation)  │ Rule-driven, gaps documented │
│ 7. Audit logging               │ JSON on stderr               │
│ 8. Container isolation         │ Non-root Alpine image        │
└──────────────────────────────────────────────────────────────┘
```

## Caller identity — mandatory for PHI

This is the change most likely to break an existing deployment.

Before lane H, the tool layer built its `SecurityContext` with no `userId`. Measured against a live FHIR server, the result was that **every IDENTIFIABLE resource was suppressed before masking** — the masking engine never executed in production, while the documentation described it as active.

`identity.ts` (in `src/security/`) supplies the missing identity. The enforcement point is `performComplianceChecks` in `security-middleware.ts`:

```ts
if (context.phiLevel === PHILevel.IDENTIFIABLE || context.phiLevel === PHILevel.RESTRICTED) {
  if (!context.userId)   { violations.push('PHI access requires authenticated user'); blockRequest = true; }
  if (!context.sessionId || context.sessionId === 'anonymous') { ...; blockRequest = true; }
}
```

**With no configured principal, every IDENTIFIABLE or RESTRICTED read is refused with the fixed text `Access denied` and no resource body.** The audit record carries the reason code (`no_principal`); the client never sees it. That is the intended fail-closed behaviour, and an unconfigured deployment behaves bit-for-bit as the old one did: denied.

### Configuring a principal

```powershell
# PowerShell
$env:MCP_SERVICE_PRINCIPAL_ID = "svc-analytics"
$env:MCP_SERVICE_PRINCIPAL_SCOPES = "system/*.read"
```

```bash
# bash
export MCP_SERVICE_PRINCIPAL_ID="svc-analytics"
export MCP_SERVICE_PRINCIPAL_SCOPES="system/*.read"
```

The scope set is closed. Anything outside it is a **startup error**, not a silent downgrade — a DLP control should refuse to start rather than quietly resolve to something weaker.

| Scope | Grants | Notes |
|---|---|---|
| `system/*.read` | `patient:read` | One spelling per grant |
| `system/*.write` | `patient:write` | One spelling per grant |
| `x-restricted/*.read` | `restricted:read` | Non-standard `x-` prefix on purpose |

**A Principal can read every patient the upstream credentials expose.** There is no per-patient or per-user compartment enforcement. For that reason `patient/*` and `user/*` scopes (for example `patient/*.read`) are rejected at startup: they would suggest a limit that is not applied. Limit what a Principal can reach by limiting what the upstream FHIR credentials (`FHIR_TOKEN`) can reach.

Scope spelling follows SMART on FHIR for the `system/` prefix only. It does not imply a SMART authorization server exists here — it does not.

The RESTRICTED tier (Coverage, Claim, ExplanationOfBenefit, Bundle, Binary) has no SMART equivalent. Reaching it requires `x-restricted/*.read`, which cannot be mistaken for a standard scope and never comes along for the ride with an ordinary read scope.

### What configuration cannot do

By construction, a configured principal always has `roles: []`, never sets `phiAccessLevel`, and carries no emergency flag. The authorization engine no longer has any grant route of its own: it recognises only the `patient:read` and `restricted:read` permissions that the gate issues from the scope table, and it ignores roles, any per-user PHI level and wildcard permissions such as `admin:*` or `patient:*`. The gate is the single authorization authority; the engine only decides what to mask. The scope table is therefore the complete statement of what configuration can grant. Emergency (break-glass) access has been removed from the engine, so no principal and no environment variable can obtain unmasked PHI that way.

### Transport binding

| Transport | Provider | Behaviour |
|---|---|---|
| stdio | `StaticIdentityProvider` | One principal for the process lifetime |
| HTTP/SSE | `RequestScopedIdentityProvider` | Principal carried in `AsyncLocalStorage`, entered in `http.ts` **only after** the bearer token is verified. `runWithPrincipal(undefined, …)` explicitly *exits* the store, so no request inherits another's principal. |
| default | `ANONYMOUS_IDENTITY_PROVIDER` | Returns `undefined` — omitting a provider denies rather than grants |

### HTTP authentication is a shared secret

`AUTH_TOKEN` is a static bearer token (or a comma-separated list, one per caller, each mapped to its own Principal) compared as `sha256` digests in constant time. One deployment is one service identity behind your gateway unless several tokens are configured. A session can only be used by the token that opened it; sessions are capped and closed when idle. It is **not** OAuth2, has no expiry, no rotation, no per-user identity and no revocation.

Two consequences worth stating plainly:

- **The HTTP transport refuses to start without a token.** An unset/empty `AUTH_TOKEN`, or one shorter than 32 characters, exits with an error before the port is opened. `ALLOW_UNAUTHENTICATED_HTTP=true` is the only way to run open: `authenticate()` then returns `allowed: true`, binds no principal (PHI stays denied), and non-PHI operations are reachable by anyone who can route to the port. A short token is rejected even with the flag.
- **Default bind is `127.0.0.1`.** Set `HOST` to listen elsewhere (for example `0.0.0.0` in a container) and put the port behind your own gateway and firewall. `Host` headers outside the allow-list (`localhost`, `127.0.0.1`, `[::1]`, the `HOST` value, plus `ALLOWED_HOSTS`) and `Origin` headers outside `ALLOWED_ORIGINS` are answered `403`, which blocks DNS-rebinding and cross-site browser requests. CORS headers are sent only for an allow-listed origin; there is no `*` default.
- **Responses** carry `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. Malformed request bodies get a fixed `400 Bad Request` (`text/plain`) that never echoes the body. No header claims compliance; headers are not a control.
- **Setting a principal does not authenticate anyone.** It only declares who a verified caller *is*. If you set `MCP_SERVICE_PRINCIPAL_ID` without `AUTH_TOKEN` on the HTTP transport, the startup banner warns about it, and the identity is not bound to unverified requests.

Terminate TLS in front of this and restrict network access to the port. The token travels in a header.

## PHI masking

Masking runs only after authorization allows the read. The rule set is assembled from three sources, deliberately independent of each other so that adding a resource type cannot silently omit the global layer.

### Global rules (every resource type, regardless of the per-type `switch`)

| Rule | Effect |
|---|---|
| `identifier` | pseudonym token |
| narrative `text` / `text.div` | removed by default; `narrativePolicy: 'scrub'` is the alternative |
| Attachment `.data` at ten paths | removed; `contentType`, `size`, `hash`, `title`, `creation` retained so the model still knows a document exists |
| `meta.source` | removed — pipelines build it from the record they extracted |
| `meta.security[].display`, `meta.tag[].display` | removed; `system`+`code` **retained deliberately**, because deleting the confidentiality label would tell a downstream consumer the resource is less sensitive than it is |
| person-valued `Reference`s | tokenized |

### PHI-level defaults at IDENTIFIABLE

`name` → `***`; `identifier` → token; `birthDate`, `address`, `telecom`, `contact`, `communication` → removed.

`birthDate` is **removed**, not partially masked. Note the rule-set inconsistency behind that: the Patient per-type rule in `phi-classifier.ts` says `birthDate: partial` ("year only"), but the IDENTIFIABLE default says `remove` and is applied first, so `partial` then sees an absent value. `phi-authz-canary.test.ts` asserts `masked.birthDate` is `undefined` and passes. The `partial` rule is dead code and should be deleted so the two tables stop disagreeing.

What else passes through in `safe` mode: other dates, `gender`, `maritalStatus`, `deceased*` and `multipleBirth*` are not generalised or removed. That is one reason the output is pseudonymised and not de-identified.

### Structural handling

- **`contained[]` and `Bundle.entry[].resource`** are classified and masked as resources in their own right, not walked as plain objects.
- **`extension[]` / `modifierExtension[]`** are *rebuilt from a whitelist* rather than filtered by a denylist. `url` survives so the consumer is told which extension was present; every `value[x]` is dropped. This covers extensions on **primitives** via the `_field` sibling (`_birthDate.extension[]`), which has no dot-path and so cannot be expressed as a masking rule at all. `modifierExtension` is included because it carries the same free-form payload and differs only in that ignoring it changes meaning.
- **RESTRICTED** removes all fields except `resourceType`.

### Pseudonym tokens are per-process

`PT_` + 12 base64url characters, derived as `HMAC-SHA256(sessionKey, value)`. The session key is `crypto.randomBytes(32)` created in the `PHIMaskingEngine` constructor; production constructs the engine with no key (in `phi-authorization-engine.ts`) and **nothing persists it**.

| Property | Consequence |
|---|---|
| Stable within a process | `resource.id` and `Reference.reference` tokenize to the same value across Condition, Observation, Encounter, MedicationRequest, Procedure and DiagnosticReport, so a masked bundle stays internally joinable |
| Not stable across restarts | The same patient gets a different token after a restart |
| No persistence path | Cross-session longitudinal linkage is **impossible by design** — a genuine unlinkability property |
| — | **Any consumer caching `PT_` tokens as stable keys will break silently**, splitting one patient into two records. Treat a token as valid only within the response set it arrived in. |

`rotateSessionKey()` drops every derived pseudonym. There is currently no supported way to supply a stable key from configuration; adding one would trade unlinkability for linkage and should be a deliberate, documented decision.

### `PHI_MODE=trusted` disables PHI protection

`safe` (default) produces **pseudonymised** output. It is not de-identified in the HIPAA sense.

`trusted` constructs the PHI authorization engine with `enabled: false`. Every resource then takes the `protection-disabled` bypass:

| Control | `safe` | `trusted` |
|---|---|---|
| Per-resource PHI authorization (identity and scope vs PHI level) | enforced | **not run** |
| Structural masking, pseudonym tokens, free-text and attachment handling | applied | **not applied**; upstream data is returned unmodified |
| RESTRICTED-type reduction to `resourceType` | applied | **not applied** |
| Input validation, tool permission and type allow-list, rate limiting | enforced | enforced |
| Audit logging | on unless `ENABLE_AUDIT=false` | on unless `ENABLE_AUDIT=false` |

Startup controls (`validateStartup()` in `startup-config.ts`, called by both entry points):

1. `PHI_MODE=trusted` without `PHI_TRUSTED_MODE_ACK=true` exits with status 1 and a message that names the variable.
2. With the acknowledgement, a warning is written to stderr and one `phi_masking_disabled` audit record is written. If audit is disabled, only the stderr warning is produced.
3. Any other `PHI_MODE` value is a startup error.

## Rate limiting

Five built-in buckets, all with a **one-minute** window. Each is keyed on the transport's connection id (falling back to the session id), never on the user id, so a Principal cannot widen its budget by opening more connections.

| Bucket | Limit | Used for |
|---|---|---|
| `default` | 100 / min | Calls that match no other bucket |
| `search` | 50 / min | Operations whose name contains `search` |
| `phi_access` | 20 / min | IDENTIFIABLE and RESTRICTED resources when no `phi_strict` override is registered |
| `write` | 10 / min | Operations whose name contains `create` or `update` |
| `ip_based` | 200 / min | Calls with no user id and a remote address |

Both entry points also register a sixth, `phi_strict`, which replaces `phi_access` for IDENTIFIABLE and RESTRICTED calls: 10 / min in `PHI_MODE=safe` and 20 / min in `trusted` (capped at the `phi_access` ceiling). Suspicion scores decay with elapsed time and blocks expire.

Thresholds are **compiled in** and cannot be changed by configuration. Verify the behaviour against your own traffic before relying on these numbers.

### Denial reasons and client text

Every refusal carries one typed reason code from a single exhaustive union (`DenialReason`, `src/security/denial-reasons.ts`). The code goes into the audit record. The client never sees the code: it sees one of three fixed texts, chosen by one table, and the text never echoes the tool name, arguments, a counter, a retry-after value or a rate-limit key.

| Client text | Reason codes |
|---|---|
| `Access denied` | `no_connection_id`, `unknown_tool`, `no_principal`, `permission_denied`, `restricted_permission_denied`, `audit_disabled`, `ip_blocked`, `compliance_violation`, `security_check_failed`, `phi_denied`, `gate_error` |
| `Invalid arguments` | `invalid_arguments`, `resource_type_missing`, `resource_type_mismatch`, `resource_type_not_allowed` |
| `Rate limit exceeded, retry later` | `rate_limited`, `suspicious_activity` |

The rate-limit text is shown **only to a caller that already passed identity and permission**. An unauthenticated or unauthorized caller is refused before the limiter runs, and if a limiter code ever reaches such a caller it is still answered `Access denied`, so throttling cannot be used to probe which grants exist. A manual IP block (`ip_blocked`) promises no retry, so it also answers `Access denied`. When the PHI guard withholds a resource the reason is `phi_denied` and the text is the fixed `Access denied`; the engine's own reason text is never forwarded.

## Input validation

There is one validation system: the zod schemas in `src/tools/schemas.ts`. The security gate parses a tool call's arguments once with the schema of its registry record, and the parsed value is all that goes onward. The same schemas generate the published `tools/list` input schemas. The Joi-based `InputValidator` and the `joi` dependency of the server package are gone, and `SecurityMiddleware` no longer validates input (it keeps rate limiting and the compliance and off-hours checks).

- Body size (1 MiB) and nesting depth (32) are checked **before** parsing (`checkBodyLimits`, `src/tools/body-limits.ts`).
- `resourceType` must be one of the 146 FHIR R4 resource types for reads and searches, and one of 20 for writes. See [Resource coverage and policy](#resource-coverage-and-policy).
- `id` must match `/^[A-Za-z0-9\-_.]+$/`, 1–64 characters.
- Search `params` keys must be identifiers, values are bounded (500 characters, 100 array entries), `_count` is an integer from 1 to 1000, and `_include`, `_revinclude`, `_has` and `_filter` are rejected unless `allowAdvancedSearchParams` is set on the schema (the shipped tool never sets it). `_sort` and `_elements` entries are pattern-checked; the element-name rule is defined once, in `src/providers/url-safety.ts`.
- Writes: the body's `resourceType` must be present, equal to the top-level `resourceType`, and on the write allow-list. These carry the audit reason codes `resource_type_missing`, `resource_type_mismatch` and `resource_type_not_allowed`; every other schema failure is `invalid_arguments`. The client always receives the fixed text `Invalid arguments`.
- Values are never rewritten: there is no text sanitising and no SQL-style keyword deny-list.
- Rejected values are **not interpolated into error messages**, because those messages are returned to the caller *and* handed to the audit logger. Validation failures name the field, not the value. A rejected search-parameter name carries no field at all, since it is arbitrary caller-controlled text.

## Audit logging

Structured JSON, written with `console.error` to **stderr** by default. stdout is the MCP protocol channel — an audit trail written there lands wherever the client pipes the protocol rather than in a log the covered entity controls. `AUDIT_SINK=stdout` restores the old behaviour for deployments already scraping stdout.

### What changed on this branch

| Change | Why |
|---|---|
| `originalInput` no longer written | It carried a sanitized copy of the whole request |
| Metadata: recursive structural **allowlist** | The previous shallow keyword denylist (`token\|authorization\|password\|secret\|ssn\|birthdate`) wrote given names, family names and a nine-digit national ID to the log in clear text, because `name`, `identifier` and `id` were not on it. An allowlist inverts the failure mode: an unanticipated key is dropped rather than published. |
| Every catch in the tool layer logs the error **class** only (`AuditLogger.errorClass`) | A forced throw during PHI authorization had produced `error: "boom for patient <name> MRN <id>"` in the audit stream. The same discipline now applies to the catches in the eight tool handlers (`fhir.capabilities`, `fhir.search`, `fhir.read`, `fhir.create`, `fhir.update`, `terminology.expand`, `terminology.lookup`, `terminology.translate`), the per-entry catch inside search, and the shared security gate in front of all of them. Clients get a fixed message with at most an error class or HTTP status. |
| Metadata key names checked against `/^[A-Za-z0-9_]{1,40}$/` | A key name must not become a smuggling channel for a value |
| `resourceId` -> `resourceIdHash` | Keyed HMAC-SHA256, `AH_` prefix. Previously an unsalted truncated `sha256`, which was reversible; fixed - see issue 1 |
| Denied reads now produce a record | They previously produced none. A refusal that is not recorded cannot be reviewed, and a DLP control whose refusals are invisible cannot be distinguished from one that was never consulted. |

### Audit keys and record fields

| Variable | Effect |
|---|---|
| `AUDIT_HASH_KEY` | Key for `resourceIdHash`. At least 32 bytes after decoding, as hex or base64. Set it to keep hashes comparable across restarts. Unset, a random per-process key is used, so hashes correlate only within one process lifetime. With audit enabled, a value that is too short makes the server exit at startup, naming the variable and never the value. |
| `AUDIT_CHAIN_KEY` | Optional. Same format and minimum length. When set, each record carries an HMAC chain field so a missing or edited record is detectable by whoever holds the key. |
| `ENABLE_AUDIT=false` | Turns audit logging off. A warning is written to stderr at startup and the write tools (`fhir.create`, `fhir.update`) are refused while audit is off. |

Every record carries a per-process `bootId` and a monotonic `seq`. A gap in `seq` within one `bootId` means a record did not reach the log.

### What audit logging is not

- **Completeness depends on your log collector.** The server writes to stderr. If the collector drops, truncates or rotates away lines, the server cannot know. `seq` and the optional chain let a reviewer detect gaps; they do not prevent them.
- **No FHIR `AuditEvent` resources are emitted.** The records are this project's own JSON shape.
- **Logs are not tamper-proof and there is no cryptographic validation of them.** They are console output. Integrity, retention and write-once storage are the responsibility of whatever collects stderr.
- **There is no built-in real-time alerting**, and the server creates no log files of its own. It writes to stderr; collecting, shipping and retaining that stream is the deployer's job.

## How classification works

Classification is two static mechanisms and nothing else:

1. a static resource-type matrix owned by the resource-policy module (`src/types/resource-policy.ts`; callers use `levelOf`, `isWritable` and `requiredReadGrant`, and a test fails when anything else reads the matrix), and
2. regular-expression field-name patterns (`SENSITIVE_FIELD_PATTERNS`: `/name/i`, `/identifier/i`, `/birth/i`, `/address/i`, `/phone/i`, `/email/i`, `/ssn/i`, `/social/i`, `/contact/i`, `/telecom/i`, `/photo/i`, `/image/i`).

This matters for your risk assessment: the system recognises what it was told to recognise. A PHI-bearing field with an unanticipated name is not detected by pattern matching, which is precisely why the structural and allowlist-based defences above carry the real weight.

## Security issues found by the live audit

### 1. `resourceIdHash` was reversible - FIXED

**Severity: high. Status: fixed (lane J, commit `4b5ba63`).**

The original `AuditLogger.hashIdentifier` (now implemented in `security/audit/key-chain.ts`, behind the `AuditLogger` facade in `audit-logger.ts`):

```ts
return createHash('sha256').update(value).digest('hex').substring(0, 16);
```

Unsalted, unkeyed, truncated. Its docstring claims it is "not a reversible identifier on its own." That is false for the identifier spaces this server handles. A live patient id was recovered from a log line by direct comparison against `sha256(id)`.

The repository already condemned this exact construction. `src/tests/fixtures/canary.ts` computes `LEGACY_UNSALTED_SHA256` identically and documents it as the **pre-fix** behaviour:

> the Israeli ID space is ~10^8 after the check digit, so a complete rainbow table over these values is minutes of GPU time — the value below is therefore equivalent to publishing the ID.

The audit logger and the canary module contradict each other, and the canary module is correct.

**Fix:** the digest is now a keyed HMAC-SHA256 with an `AH_` prefix, and the docstring's safety claim is gone. Set `AUDIT_HASH_KEY` (see [Audit keys and record fields](#audit-keys-and-record-fields)) for hashes that stay comparable across restarts. Rotating the key breaks historical log correlation, so make that trade explicitly. Hashes already written to old logs remain recoverable; treat them as sensitive.

**OWASP:** A02:2021 Cryptographic Failures; A09:2021 Security Logging and Monitoring Failures.

### 2. Free text unmasked on several clinical resource types - FIXED

**Severity: high. Status: fixed (lane J, commit `4b5ba63`).**

Before the fix, `PHIClassifier.getResourceSpecificMaskingRules()` had `case` arms for Patient, RelatedPerson, Observation, Encounter, Coverage, Organization, Practitioner, DocumentReference and DiagnosticReport — and **none** for Condition, MedicationRequest, Procedure or CarePlan. Those types receive only the global rules.

| Resource | Unmasked |
|---|---|
| Condition | `note[].text`, `code.text` |
| MedicationRequest | `note[]`, `dosageInstruction[].text` |
| Procedure | `note[]`, `report[].display` |
| CarePlan | `description` |
| DiagnosticReport | `presentedForm[].title`, `presentedForm[].url` — `conclusion` and `presentedForm[].data` *are* handled |

Observation (`note` → remove) and Encounter are clean. **This is inconsistency between rule sets, not uniform absence** — the same defect shape as the `identifier` and `extension` findings before it: a guarantee expressed once per resource type is missing for every type nobody got to.

Clinical notes are where a patient name or ID actually ends up in practice. Before the fix, a Condition whose structured fields were fully masked could still return a `note[0].text` such as "Patient <name>, ID <national id>, seen today".

**Fix:** free-text handling was hoisted into the global rule layer (`GLOBAL_FREE_TEXT_MASKING_RULES`), the way `identifier` and references already were, so a resource type added later inherits it.

### 3. `resourceType` log-injection channel - FIXED

**Severity: medium. Status: fixed (lane J, commit `4b5ba63`).**

Before the fix, `handleRead` copied `args.resourceType` straight into the `SecurityContext`. On denial, `auditSecurityDenial` in `security-middleware.ts` wrote `context.resourceType` verbatim into the audit record twice, as a top-level field and inside metadata. **That path runs before validation succeeds and without authentication.**

`resourceType` was on the audit allowlist (now `security/audit/record-shaping.ts`; `audit-logger.ts` is the facade). Allowlisted *keys* are checked against `/^[A-Za-z0-9_]{1,40}$/`; allowlisted *values* are only length-bounded by `boundString` — no character filtering, so newlines and JSON survive. An unauthenticated caller can write chosen text, including forged record boundaries, into the audit stream, corrupting exactly the artifact a breach investigation depends on.

**Fix:** `resourceType` is no longer on the audit allowlist and passes through `AuditLogger.safeResourceType()`, which emits a placeholder for any value that is not an R4 resource type name. This is the same discipline the tool schemas apply to their issue messages (fixed text, never the rejected value).

**OWASP:** A09:2021 Security Logging and Monitoring Failures; CWE-117 Improper Output Neutralization for Logs.

### 4. Open design question: is a logical `id` a direct identifier?

**Severity: informational. Status: undecided, deliberately.**

`PHIClassifier` in `phi-classifier.ts` sets `hasDirectIdentifiers` when it finds an `identifier` key, or an `id` key **below** the top level, and then upgrades `MINIMAL` to `IDENTIFIABLE`. A bare top-level `id` does not count, so a resource such as an `Organization` that carries only a logical id classifies as `MINIMAL`. A test records that behaviour, and `test-baseline.json` is empty.

The maintainer has not ratified the policy. The current behaviour is the working choice, and the question stays open:

- Treating a top-level `id` as non-identifying **reduces protection** compared with the earlier rule: a server-assigned `id` can be a re-identification handle when combined with anything else.
- Restoring the earlier rule would make `PHILevel.MINIMAL` unreachable in practice, and the `Organization` test would have to change to expect `identifiable`.

Nothing here is a defect to be closed silently. Record the decision before relying on either reading.

### Resource coverage and policy

Every **FHIR R4 (4.0.1) resource type** is readable and searchable: 146 concrete types, the full normative `http://hl7.org/fhir/resource-types` code system minus the abstract `Resource` and `DomainResource`. The list, each type's category and its PHI level live in one module, `packages/mcp-fhir-server/src/types/r4-resources.ts`. The input allow-list (the tool schemas in `src/tools/schemas.ts`), the schemas' write check and every level lookup derive from it through `src/types/resource-policy.ts` (`levelOf`, `isWritable`, `requiredReadGrant`), and `src/tests/r4-resources.test.ts` compares it with an independent copy of the official names. Names outside R4 are rejected, and any name that is not an R4 type, and any non-string value, classifies `RESTRICTED` (fail closed).

| Category | PHI level | Types | What it means for a caller |
|---|---|---|---|
| Clinical (patient-linked) | `IDENTIFIABLE` | 53 | Masked: pseudonymised references, hashed identifiers, free text, narrative and attachments removed. Needs `patient:read` and a configured principal. Includes Patient, Observation, Immunization, Specimen, Communication, QuestionnaireResponse, Flag, DetectedIssue, ImagingStudy, Media, Consent, DocumentReference, Composition, List, Group, Task. |
| Administrative / organisational | `MINIMAL` | 34 | Masked with the lighter rule set. Organization, Location, Practitioner, PractitionerRole, HealthcareService, Endpoint, Device*, Medication*, Substance*, MedicinalProduct*, Slot and similar. |
| Conformance, terminology, definitional | `NONE` | 31 | Returned unmasked unless the body carries a patient reference, embedded content or an attachment, which raises it to `IDENTIFIABLE`. ValueSet, CodeSystem, StructureDefinition, Questionnaire, PlanDefinition, Library, Measure and similar. |
| Financial | `RESTRICTED` | 16 | Body stripped to `resourceType`; needs `restricted:read`. Account, Claim, ClaimResponse, Coverage, ExplanationOfBenefit, Invoice, PaymentNotice, PaymentReconciliation, Contract, InsurancePlan, ChargeItem and similar. |
| Administrative, kept restricted | `RESTRICTED` | 2 | Person, RelatedPerson (existing level kept). |
| Infrastructure / cross-cutting | chosen per type | 10 | See below. |

Deliberate per-type choices (the one-line reasons are also in the module):

| Type | Level | Reason |
|---|---|---|
| Person, RelatedPerson | `RESTRICTED` | Existing level kept. Cross-record identity; same IL-Core national-ID slice as Patient. |
| Linkage | `RESTRICTED` | Asserts records belong to one person, which is a re-identification aid. |
| Basic | `RESTRICTED` | Arbitrary extension-defined content that cannot be classified. |
| AuditEvent | `RESTRICTED` | Security log: user ids, network addresses, base64 queries. |
| Subscription | `RESTRICTED` | `channel.header` and `channel.endpoint` routinely carry credentials. |
| Binary | `RESTRICTED` | Raw base64 payload. The body is stripped, so `data` never reaches the caller. |
| Bundle, Parameters | `RESTRICTED` | Containers; stripped wholesale. Search results are de-structured entry by entry instead. |
| Provenance | `IDENTIFIABLE` | Names agents and targets; `signature.data` is removed. |
| OperationOutcome | `IDENTIFIABLE` | Servers echo request values into `issue[].diagnostics`; that element is removed. |
| MessageHeader | `IDENTIFIABLE` | Points at focus resources and sender/receiver contacts. |
| List, Composition, Group | `IDENTIFIABLE` | Curated or document-level patient-linked content. `List` was absent from the old matrix and fell through to `RESTRICTED`; nested `section[].text` narratives are now removed. |
| Media | `IDENTIFIABLE` | **Changed from `RESTRICTED`.** `content.data` and `content.url` are removed (tested). |
| Schedule | `IDENTIFIABLE` | `actor` may be a Patient. |
| Endpoint | `MINIMAL` | `header[]` is removed globally because it may hold an Authorization header. |
| ChargeItemDefinition, InsurancePlan, Contract | `RESTRICTED` | Financial module; commercially or legally sensitive. |
| MeasureReport, ResearchStudy, Device | `MINIMAL` | Existing level kept. An individual MeasureReport still has its `subject` pseudonymised. |

No other previously classified type changed level. 97 types that were absent from the old 49-entry matrix (and so fell through to `RESTRICTED`) are now classified by the tables above.

**DocumentReference.** It was `IDENTIFIABLE` but rejected at validation, because it was missing from the old 20-name allow-list. It is now reachable. That is acceptable because its attachments are masked and the masking is tested: `content[].attachment.data` and `.url` are removed, as are `title`, `description` and `subject.display`, while `contentType` and `size` survive so a model learns that a document exists. The end-to-end check (L9 in `scripts/lane-h-e2e.mjs`) now asserts that the type reaches the FHIR layer and that a name outside R4 is still refused.

**Attachments.** `Media`, `Communication`, `Task`, `Provenance`, `Contract`, `Library` and any other type that carries an `Attachment` or `Signature` have `data` removed at any depth, and `url` removed from Attachment-shaped objects. `Binary` is stripped wholesale. This is covered for `DocumentReference`, `Media`, `Binary`, `Task`, `Provenance` and a nested `Composition` narrative in `r4-resources.test.ts`.

**Writes are not widened.** `fhir.create` and `fhir.update` stay limited to the 20 types that were write-allowed before: Patient, Observation, Condition, MedicationRequest, Encounter, Procedure, DiagnosticReport, AllergyIntolerance, CarePlan, Organization, Practitioner, Location, Device, ValueSet, CodeSystem, StructureDefinition, CapabilityStatement, Coverage, ExplanationOfBenefit, Claim. Any other R4 type is readable but refused for writes (`resource_type_not_allowed` at the gate, `resource_type_not_writable` in the validator). Recommendation, not applied because it would change existing behaviour: that set already contains three `RESTRICTED` financial types (Coverage, ExplanationOfBenefit, Claim) and four conformance types (ValueSet, CodeSystem, StructureDefinition, CapabilityStatement). Narrowing writes to the clinical subset is the safer end state; do it by clearing `writable` in `r4-resources.ts`.

**Residual risks.** Conformance types are `NONE` and unmasked, so a `contact`, `publisher` or `author` ContactDetail on a ValueSet or Library is returned as authored. `MeasureReport` is `MINIMAL`, not `IDENTIFIABLE`, although an individual report names a subject. `Observation.valueSampledData.data` is deliberately not treated as an attachment. A live per-type read sweep against a public server is a separate step (task 15.2); until it has run, the rule sets for the newly reachable types are covered by unit tests, not by observed upstream output.

## Production deployment

### Environment

```powershell
# PowerShell
$env:NODE_ENV = "production"
$env:PHI_MODE = "safe"
$env:ENABLE_AUDIT = "true"
$env:AUDIT_HASH_KEY = "<random key, at least 32 bytes, hex or base64>"

# Upstream: required unless FHIR_ALLOW_PUBLIC_DEMO=true (public demo, no real data)
$env:FHIR_BASE_URL = "<https URL of your FHIR server>"

# Identity — without this, every IDENTIFIABLE read is denied
$env:MCP_SERVICE_PRINCIPAL_ID = "svc-production"
$env:MCP_SERVICE_PRINCIPAL_SCOPES = "system/*.read"

# HTTP transport
$env:MCP_TRANSPORT = "http"
$env:PORT = "8080"
$env:AUTH_TOKEN = "<random secret, at least 32 characters>"   # required; or ALLOW_UNAUTHENTICATED_HTTP=true for an open bridge
$env:HOST = "127.0.0.1"   # default bind; 0.0.0.0 only behind a gateway, with ALLOWED_HOSTS set
```

```bash
# bash
export NODE_ENV=production
export PHI_MODE=safe
export ENABLE_AUDIT=true
export AUDIT_HASH_KEY="<random key, at least 32 bytes, hex or base64>"
export FHIR_BASE_URL="<https URL of your FHIR server>"
export MCP_SERVICE_PRINCIPAL_ID="svc-production"
export MCP_SERVICE_PRINCIPAL_SCOPES="system/*.read"
export MCP_TRANSPORT=http
export PORT=8080
export AUTH_TOKEN="<long random secret>"
```

`npm run start:http` uses POSIX `VAR=x command` prefix syntax and **fails on PowerShell**. Set the variables first and run `node dist/http.js` directly.

`BRIDGE_AUTH_TOKEN`, `BIND_HOST`, `TRUST_PROXY`, `REQUIRE_HTTPS` and `SECURITY_LOGGING` are read by the `packages/examples/http-bridge` example only. Setting them has no effect on the MCP server. (`ALLOWED_ORIGINS` is read by both.)

### Build before deploying

`dist/` is gitignored but is what `main`, `bin`, `npm start`, `npm run start:http` and the Dockerfile all load. Jest runs against `src/`. **A green test suite does not mean the deployed path carries the fixes.** Run `npm run build` before every deployment and after every pull that touches `src/`; a stale `dist/` will serve pre-remediation masking code while CI stays green.

### TLS termination

```nginx
server {
    listen 443 ssl http2;
    server_name your-fhir-mcp-domain.com;

    ssl_certificate     /path/to/certificate.crt;
    ssl_certificate_key /path/to/private.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
    ssl_prefer_server_ciphers off;

    add_header Strict-Transport-Security "max-age=63072000" always;

    location / {
        proxy_pass http://localhost:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### Container hardening

The shipped `Dockerfile` is a multi-stage build on `node:18-alpine` running as a non-root user, and `docker-compose.yml` is the reference deployment. Recommended additions if you are writing your own compose file:

```yaml
services:
  fhir-mcp-bridge:
    security_opt: [ "no-new-privileges:true" ]
    read_only: true
    tmpfs: [ "/tmp:noexec,nosuid,size=100m" ]
    cap_drop: [ ALL ]
    deploy:
      resources:
        limits: { cpus: '1.0', memory: 512M }
```

## HIPAA considerations

This section lists what the software contributes toward a Security Rule assessment. **It is not an attestation, and several safeguards are the deployer's responsibility, not the software's.**

| Safeguard | Provided by FHIR-MCP | Your responsibility |
|---|---|---|
| §164.312(a) Access control | Fail-closed PHI authorization; scope-gated principal | Real user authentication; the shared `AUTH_TOKEN` is not per-user attribution |
| §164.312(b) Audit controls | Structured record per allowed and denied access | Log shipping, retention, integrity, review. Completeness depends on your log collector. **Logs written before the issue 1 fix hold recoverable ids.** |
| §164.312(c) Integrity | — | Log write-once storage, backup integrity |
| §164.312(e) Transmission security | — | TLS termination; the server speaks plain HTTP |
| §164.308 Administrative | — | Workforce training, incident response, BAAs, risk analysis |
| §164.310 Physical | Non-root container, resource limits | Host and datacentre controls |
| De-identification (§164.514) | Rule-driven masking + pseudonymisation | **Neither Safe Harbor nor Expert Determination is claimed.** The output is pseudonymised, not de-identified: dates other than `birthDate`, `gender`, `maritalStatus`, `deceased*` and `multipleBirth*` pass through, and masking relies on named rules. |

## Security testing

```bash
cd packages/mcp-fhir-server
npm test              # the gate expects zero failing tests
npm run test:gate     # + enforce test-baseline.json in both directions
npm run test:e2e      # scripts/lane-h-e2e.mjs
npm audit --audit-level high
```

The PHI-specific suites are the useful security artifact. `phi-canary.test.ts` plants a single canary value in every element a FHIR resource can hide an identifier in and **asserts the leaky path actually ran before asserting the leak is gone** — a non-vacuous test, which is the property the original QA pass lacked. `phi-authz-invariant.test.ts` pins the structural rule that any `allowed: true` at IDENTIFIABLE or above carries a non-empty rule set.

Not performed on this branch: penetration testing, container image scanning, formal dependency review. These are work items, not completed items.

## If you suspect a breach

1. **Contain** — revoke `AUTH_TOKEN`, restrict network access to the port, preserve the audit stream before rotation.
2. **Assess scope with issue 1 in mind** — `resourceIdHash` values written by a build that predates the fix are recoverable by anyone who obtains them. Treat those historical audit logs as PHI-bearing.
3. **Check free-text exposure** — if Condition, MedicationRequest, Procedure, CarePlan or DiagnosticReport resources were read through a build that predates the issue 2 fix, assume clinical notes reached the model unmasked.
4. **Check log integrity** — in a build that predates the issue 3 fix, `resourceType` was attacker-controllable in denial records, so those audit records may contain forged content. Use `bootId` and `seq` (and the chain field, if `AUDIT_CHAIN_KEY` was set) to look for gaps.
5. **Verify the deployed build** — confirm `dist/` was rebuilt from the branch you think is running. A stale `dist/` is an easy way to have been running unremediated code.

## References

- [HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE-117: Improper Output Neutralization for Logs](https://cwe.mitre.org/data/definitions/117.html)
- [HL7 FHIR Security](https://www.hl7.org/fhir/security.html)
- [Trivy](https://github.com/aquasecurity/trivy) for container scanning

---

**** Phase 2 — real OAuth2 / SMART-on-FHIR token verification and an advanced policy engine — is not started. `identity.ts` defines the seam it plugs into. Consult your organisation's security and compliance teams before deploying against real patient data, and give them [the audit findings section](#security-issues-found-by-the-live-audit) above.
