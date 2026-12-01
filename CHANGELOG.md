# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Task 16.5 (F10): typed denial reasons. One exhaustive `DenialReason` union and one reason-to-text table live in `src/security/denial-reasons.ts`. Client texts: `Access denied` for identity, permission, audit-off, unknown-tool, `phi_denied`, `ip_blocked`, compliance and gate failures; `Invalid arguments` for schema failures; and the new `Rate limit exceeded, retry later` for `rate_limited` and `suspicious_activity`, with no counters, retry-after value or key. The rate-limit text goes only to a caller that already passed identity and permission, so throttling cannot probe grants. `RateLimiter` and `SecurityMiddleware` now return typed codes (`rate_limited`, `suspicious_activity`, `ip_blocked`, `compliance_violation`, `security_check_failed`) instead of upper-case strings such as `RATE_LIMIT_EXCEEDED`. The PHI-guard denial in reply shaping uses `phi_denied` and the fixed `Access denied`; the former `Access denied: <engine reason>` text is gone, and a reply hook that withholds a result returns a reason, not text. `permission_mismatch` is not a reason (it cannot occur since 16.4). Because the middleware also returns codes, the old `HEALTHCARE_COMPLIANCE_VIOLATION` string no longer reaches clients: an unconfigured principal is answered `Access denied` (audit reason `no_principal`). Audit records carry the reason code. End-to-end check L10 covers the 11th rapid read on one connection.
- Task 16.1 (F3, F4): one resource policy and one authorization authority. `src/types/resource-policy.ts` is now the only reader of the per-type PHI matrix and exports `levelOf`, `isWritable` and `requiredReadGrant`; the classifier (two sites), masking engine, `fhir-tools.ts`, audit logger, gate and security headers use them. `RESOURCE_PHI_MATRIX` is no longer exported from `phi-types.ts`. Unknown, non-string and prototype names still resolve to `RESTRICTED`. A characterization test pins every allow and deny outcome across all 146 types.
- `PHIAuthorizationEngine` no longer grants access through the `admin` and `clinician` roles, `phiAccessLevel`, or the `patient:*` and `admin:*` permissions. It recognises only `patient:read` and `restricted:read`, the grants the gate issues. No production path used the removed routes (a configured Principal always has `roles: []` and no PHI level). `User.phiAccessLevel` is removed from the type.
- Task 16.8 (F9): dead emergency code removed. `SecurityContext.isEmergencyAccess`, its compliance check, the `emergency_access_attempt` audit event and the off-hours exemption keyed on it are gone from `SecurityMiddleware`. The `emergency` rate-limit bucket and its operation-name selection are gone from `RateLimiter`, and `emergencyAccess` is gone from the audit key allow-list. Nothing in production set the flag. An operation whose name contains `emergency` now uses the `default` bucket (100 / min) instead of a 5 / min bucket. Off-hours IDENTIFIABLE access is still flagged, never blocked. There are now five built-in buckets plus `phi_strict`, and the docs say so.

- Task 16.7 (F7, F8): large modules split, no behaviour change. `src/security/phi-masking-engine.ts` (1798 lines) is now a 234-line facade over `src/security/masking/` (one module and one rule table per pass: extensions, bare references and identifier shapes, free text, references and logical ids, Safe Harbor, nested resources, id-shaped strings, plus rule application and resolution, pseudonym derivation and deep clone). The pass order is one table, `MASKING_PASSES`, pinned by `masking-pass-order.test.ts`. `src/security/audit-logger.ts` (821 lines) is now a 197-line `AuditLogger` facade over `src/security/audit/` (`record-shaping.ts`, `key-chain.ts`, `sink.ts`). Import paths, constructors, method signatures and every export of both old modules are unchanged. The `console.*` allow-list moved from `security/audit-logger.ts` to `security/audit/sink.ts`; the `process.env` allow-list names `audit/key-chain.ts` and `audit/sink.ts`.
- Task 16.7 (F8): the security-header manager moved from `src/security/security-headers.ts` to `src/security-headers.ts`, next to `http-listener.ts`. `SecurityMiddleware` no longer owns or imports it: `SecurityMiddlewareConfig.enableSecurityHeaders` and `securityHeaderOverrides`, `SecurityResult.headers` and `getStats().securityHeaders` are removed. Nothing on the wire changes (the listener already built its own headers; the middleware's copy was never sent).
- Test fix (16.7): `schemas.search-params.property.test.ts` no longer fails on rare seeds. The old assertion treated a short generated key such as `d ` or `ed s` as echoed because it is a substring of the fixed rejection text; it now proves the message set is identical for every malformed key, plus a long-unique-key check.
- Task 16.6 (F5): one validation system. Every argument rule of the Joi-based `InputValidator` now lives in the zod schemas in `src/tools/schemas.ts` (search-parameter keys and value bounds, `_count` at most 1000, `_include`/`_revinclude`/`_has`/`_filter` rejected unless `allowAdvancedSearchParams`, the element-name rule, id and R4 resource-type rules, and for writes the type equality and write allow-list). Body size (1 MiB) and depth (32) are checked before parsing by `checkBodyLimits` (`src/tools/body-limits.ts`). `InputValidator` (`src/security/input-validator.ts`) is deleted and `joi` is removed from `@fhir-mcp/server` (the http-bridge example keeps its own dependency). `SecurityMiddleware` no longer validates input: `enableInputValidation`, `SecurityResult.validatedInput`, the `requestData` parameter of `processRequest` and `getStats().inputValidation` are removed, and the `security.input_validation_failed` audit record is no longer emitted; schema failures are `security.gate_denied` records with the reason codes `invalid_arguments`, `resource_type_missing`, `resource_type_mismatch` and `resource_type_not_allowed`. The client reply stays the fixed `Invalid arguments`. `isValidElementParam` now has one definition (`providers/url-safety.ts`). The published `tools/list` schemas gain the numeric and pattern bounds the schemas enforce (`count` is an integer from 1 to 1000; `sort`, `elements` entries and `id` carry patterns). The restricted-read grant is now checked before the arguments are parsed, so a name that is not an R4 type is refused with `Access denied` when the caller lacks `restricted:read`, and with `Invalid arguments` when it has it.

### Added

- All 146 FHIR R4 (4.0.1) resource types are readable and searchable. One module, `src/types/r4-resources.ts`, lists them with category and PHI level; the input allow-list, the per-type PHI level (through `resource-policy.ts`), the gate's write check and the PHI-endpoint header check derive from it. Names outside R4 are still rejected and still classify `RESTRICTED`. The official list has 146 concrete types (148 codes less the abstract `Resource` and `DomainResource`), not 145.
- `DocumentReference` is reachable (it was `IDENTIFIABLE` but rejected by the old 20-name allow-list). Its attachment masking is now tested. End-to-end check L9 was inverted accordingly.

### Changed

- `Media` moved from `RESTRICTED` to `IDENTIFIABLE`; no other previously classified type changed level. `List`, `Composition` and `Group` are `IDENTIFIABLE`; `AuditEvent`, `Basic`, `Linkage`, `Parameters` and `Subscription` are `RESTRICTED`; see docs/SECURITY.md.
- `fhir.create` and `fhir.update` are NOT widened: they stay limited to the original 20 types (other R4 types are refused with `resource_type_not_allowed`).
- The per-type level table is frozen and null-prototype, so a `resourceType` of `constructor` or `toString` can no longer satisfy a `matrix[type] || RESTRICTED` lookup with an inherited function. (It now lives in `resource-policy.ts` behind `levelOf`.)

### Security

- Masking now removes any string `data` (Attachment, Binary, Signature; not SampledData) and any nested Narrative at any depth, instead of only at the paths listed in `GLOBAL_ATTACHMENT_MASKING_RULES`. `issue[].diagnostics` and `header` / `channel.header` are removed globally.

## [1.0.0] - 2026-11-26

PHI remediation lanes A-I, plus the registry-publish remediation. The version is single-sourced: the server reads `version` from its own `package.json` (`src/version.ts`) for the MCP `initialize` handshake and the `server.startup` audit record, so it always agrees with `server.json` and the npm package. The previously hardcoded `0.1.0` is gone.

### Audit field validation

- The audit logger accepts an `error` field only when it matches `^[A-Za-z][A-Za-z0-9_.:-]{0,63}$`; any other value is replaced by the placeholder `UnknownError` rather than written to the log. Call sites pass `AuditLogger.errorClass(error)` instead of `error.message`.

### Breaking

- **Identity is now required to receive any IDENTIFIABLE or RESTRICTED resource body.** Without `MCP_SERVICE_PRINCIPAL_ID` configured, every such read is denied with `HEALTHCARE_COMPLIANCE_VIOLATION`. Before lane H the tool layer built its `SecurityContext` with no `userId`, so in practice every IDENTIFIABLE resource was suppressed *before* masking — the masking engine never ran in production. The new behaviour is fail-closed and deliberate, but it is a change from what the documentation described. See "Breaking change on this branch" in `README.md`.
- **Pseudonym tokens (`PT_…`) are per-process.** The masking session key is `crypto.randomBytes(32)` with no persistence, so the same patient yields a different token after a restart. Cross-session longitudinal linkage is impossible by design; any consumer caching tokens as stable keys will break silently.

### Added

- `src/security/identity.ts` — caller identity for the MCP tool surface (lane H): `ServicePrincipal`, a closed `SCOPE_GRANTS` table using SMART on FHIR scope spelling, strict parsing that fails at startup rather than downgrading, `StaticIdentityProvider` (stdio), `RequestScopedIdentityProvider` backed by `AsyncLocalStorage` (HTTP/SSE), and `ANONYMOUS_IDENTITY_PROVIDER` as the deny-by-default. Configuration cannot grant roles, `phiAccessLevel`, or emergency access.
- `MCP_SERVICE_PRINCIPAL_ID` and `MCP_SERVICE_PRINCIPAL_SCOPES` environment variables.
- `AUDIT_SINK=stdout` to restore audit records to stdout for deployments already scraping it.
- PHI canary harness, golden-file corpus replayed in CI, and `test-baseline.json` with `scripts/check-test-baseline.mjs` enforcing it in both directions — an unlisted failure is a regression, a listed test that passes must have its entry pruned.
- `scripts/run-jest.mjs`, a portable ESM-aware jest launcher that works on Windows without `cross-env`.
- Audit records for **denied** reads. Previously a denial produced no record at all: `fhir-tools` returned as soon as `allowed` was false and never reached `logFhirOperation`.
- `scripts/lane-g-authz-leak-probe.mjs`, `scripts/lane-g-runtime-leak-probe.mjs`, `scripts/lane-h-e2e.mjs`.

### Fixed

- **Jest could not run at all under ESM.** Repaired in lane A (`edbceca`), which is why no pre-lane-A pass rate exists.
- **Masking was unreachable in production** until identity was wired (lane H) — see Breaking above.
- **Three PHI log leaks** (lane G):
  - `originalInput` (a sanitized copy of the whole request) is no longer written to audit records.
  - The authorization catch block logs the error **class** only (`AuditLogger.errorClass`), never `error.message`. A forced throw during PHI authorization had produced `error: "boom for patient <name> MRN <id>"` in the audit stream.
  - Audit metadata now passes a recursive structural **allowlist** instead of a shallow keyword denylist. The denylist had written given names, family names and a nine-digit national ID into the log in clear text because `name`, `identifier` and `id` were not on it.
- `resourceId` in audit records replaced by `resourceIdHash`, a keyed HMAC-SHA256 with an `AH_` prefix. An earlier revision of this branch used an unsalted truncated `sha256` that was reversible; that is fixed.
- `PhiGuard` construction now fails closed; an `AuditLogger` is required.
- `identifier` masking made unconditional and independent of the per-resource-type `switch`, rather than expressed once per type.
- `text.div` treated as untrusted HTML and dropped by default.
- `Attachment.data` stripped at ten known paths while `contentType`, `size`, `hash`, `title` and `creation` are retained, so the model is still told a document exists.
- `extension[]` and `modifierExtension[]` rebuilt from a whitelist — `url` retained, every `value[x]` dropped — including extensions on primitives via the `_field` sibling.
- `meta.source` removed; `meta.security[].display` and `meta.tag[].display` removed while `system`+`code` are retained deliberately, so downstream consumers are not told the resource is less sensitive than it is.
- `contained[]` and `Bundle.entry[].resource` recursed into and masked as resources in their own right.
- Person-valued `Reference` masking hoisted out of the per-type `switch`: `Condition.subject`, `Procedure.subject` and `MedicationRequest.subject` previously had no rule and emitted `Patient/<id>` raw.
- `resource.id` and `Reference.reference` tokenized uniformly across Condition, Observation, Encounter, MedicationRequest, Procedure and DiagnosticReport; the same patient yields the same token everywhere within a process (lane I).
- Masking invariant made structural: every unmasked-ALLOW path at IDENTIFIABLE and above is closed, so any `allowed: true` at that level carries a non-empty rule set (lane E).
- Pseudonym cache bounded and expiring.
- Masking-failure logging scrubbed; `suppressedCount` surfaced.

### Changed

- Audit records are emitted on **stderr** by default. stdout is the MCP protocol channel, so an audit trail written there lands wherever the client pipes the protocol rather than in a log the covered entity controls.

### Documentation

- Documentation cleaned up in a second pass. Claims that a first pass had annotated rather than removed are now deleted: the five environment variables read by nothing (`CORS_CREDENTIALS`, `RATE_LIMIT_WINDOW_MS`, `RATE_LIMIT_MAX_REQUESTS`, `FHIR_RATE_LIMIT_MAX`, `WRITE_RATE_LIMIT_MAX`) are gone from the docs rather than listed as inert; `npm run test:security` and `DEBUG="fhir-mcp:*"` are gone; the "no ML" and "no `AuditEvent`" notes now state what the code does instead of what earlier documentation said. `ALLOWED_ORIGINS`, `REQUIRE_HTTPS` and `SECURITY_LOGGING` are scoped to the `http-bridge` example, which is the only thing that reads them. `AUDIT_SINK` is documented.
- Two prompt patterns in `docs/PROMPTS.md` that masking had broken were rewritten rather than annotated: the clinical-summary template no longer has an age line (`birthDate` is removed, so there is nothing to derive one from), and the batch-analysis loop now uses a single `_revinclude` search instead of feeding a masked `PT_` token back into a second query.
- Emoji removed from every `.md` file; headings carry the structure. Semantic markers were converted to text rather than dropped.
- `QA-REPORT.md` moved from the repository root to `docs/QA-REPORT.md`, alongside the other documentation.
- `packages/examples/claude-client/README.md` and `packages/examples/copilot-integration/README.md` corrected. Both claimed masking that does not happen: "converts birth dates to ages" (`birthDate` is removed outright; the `applySafeguards()` code that computed an `age` field is on `PhiGuard.maskResource()`, which the tool surface never calls), "removes government identifiers" (they are tokenized, not removed), and "all data is automatically PHI-masked" (free text on several clinical types is not, and without a configured principal nothing is returned at all).
- Removed committed process output from the repository root: `http-bridge-8081.err.txt`, `http-bridge-8081.out.txt`, `server.err.txt`, `server.out.txt` (startup banners) and `_testout.txt` (a captured jest run whose recorded results no longer match `test-baseline.json`). Added `.gitignore` rules so they do not come back.

- `README.md` and `QA-REPORT.md` corrected. Withdrawn claims, each verified false against this branch: "19/19 tests passed (100% success rate)" (the suite could not run until lane A; the real figure is 250/258); "Phase 1 Security" and "QA" marked complete on the roadmap; SMART on FHIR / OAuth2 Authorization Code + PKCE / client credentials described as implemented (only two orphan type declarations exist); "ML-powered" PHI classification and anomaly detection (a static matrix plus regex field patterns); FHIR `AuditEvent` emission (none); tamper-proof and cryptographically validated audit logs (`console.error` output); `birthDate → "YYYY-**-**"` (removed outright); `identifier → "***"` (replaced with `PT_` tokens); bearer authentication required for all HTTP requests (only when `AUTH_TOKEN` is set — otherwise the bridge is open); and five documented environment variables read by nothing (`CORS_CREDENTIALS`, `RATE_LIMIT_WINDOW_MS`, `RATE_LIMIT_MAX_REQUESTS`, `FHIR_RATE_LIMIT_MAX`, `WRITE_RATE_LIMIT_MAX`).
- Documented the `dist/` build trap: `dist/` is gitignored but load-bearing for `main`, `bin`, `npm start`, `npm run start:http` and the Dockerfile, while jest runs against `src/`. A green suite does not mean the deployed path is fixed.
- Documented that `npm run start:http` uses POSIX `VAR=x` prefix syntax and therefore does not work in PowerShell. PowerShell equivalents added throughout.
- Documented the four security issues found by the live audit rather than omitting them.

### Fixed after the live audit

1. `AuditLogger.hashIdentifier` was unsalted, unkeyed `sha256` truncated to 16 hex and therefore reversible for low-entropy identifier spaces; a live patient id was recovered from a log line by direct comparison with `sha256(id)`. The repository's own `LEGACY_UNSALTED_SHA256` fixture defines the identical construction and calls it equivalent to publishing the ID. Now a keyed HMAC-SHA256 emitting an `AH_`-prefixed token, with the false "not a reversible identifier" docstring removed and a regression test asserting the digest is not equal to `sha256(id).substring(0,16)`.
2. Free text was unmasked on Condition (`note[].text`, `code.text`), MedicationRequest (`note[]`, `dosageInstruction[].text`), Procedure (`note[]`, `report[].display`), CarePlan (`description`) and DiagnosticReport (`presentedForm[].title`, `.url`) - those types had no `case` arm at all. Observation and Encounter were clean, so this was inconsistency between rule sets rather than uniform absence. Closed as a class: `GLOBAL_FREE_TEXT_MASKING_RULES` applies to every resource type unconditionally, so a type added later inherits the protection.
3. `resourceType` was echoed verbatim into audit logs on an unauthenticated, pre-validation denial path; allowlisted values were length-bounded but not character-filtered, so newlines and JSON survived - a log-injection channel. `resourceType` is now absent from the audit allowlist and passes through `AuditLogger.safeResourceType()`, which emits a placeholder for any value not in `RESOURCE_PHI_MATRIX`.

### Still open

4. `phi-classifier.ts:109-110` sets `hasDirectIdentifiers` on `id` **or** `identifier`, making `PHILevel.MINIMAL` unreachable. Three tests are quarantined pending the design decision, not because they are unfixable. Narrowing the rule reduces protection; keeping it means `MINIMAL` is dead code and the tests should expect `identifiable`.

Resolved in Unreleased: `DocumentReference` is now served together with every other R4 resource type.

## [0.1.0] - 2025-01-12

### Added

- Initial release of FhirMCP server
- MCP server implementation with FHIR and terminology tools
- PHI Guard with configurable masking and redaction (`safe` and `trusted` modes)
- Audit logging with structured logs and trace IDs
- Support for HAPI FHIR and HL7 terminology services
- TypeScript implementation
- Token-efficient FHIR operations with field selection and pagination
- Documentation suite (QUICKSTART.md, PROMPTS.md, README.md)

### Tools Implemented

- `fhir.capabilities` — get FHIR server capability statement
- `fhir.search` — search FHIR resources with filtering and pagination
- `fhir.read` — read specific FHIR resources by ID
- `fhir.create` — create new FHIR resources (requires write permissions)
- `fhir.update` — update existing FHIR resources with optimistic concurrency
- `terminology.lookup` — look up code properties and display names
- `terminology.expand` — expand ValueSets to get contained codes
- `terminology.translate` — translate codes between coding systems

### Security Features

- PHI masking of sensitive fields
- Scope-based access control preparation
- Audit trail with PHI-safe logging
- Configurable field masking and removal

> **Retrospective note.** Several guarantees claimed for 0.1.0 did not hold. PHI masking did not run in production, because the tool layer supplied no caller identity and every IDENTIFIABLE resource was suppressed before the masking engine was reached. "PHI-safe logging" was a shallow keyword denylist that wrote names and national IDs to the audit log in clear text. There was no executing test suite behind the "comprehensive testing" claim. All three are addressed on `integration/phase2` above.

### Testing

- Basic functionality tests against public FHIR servers
- Build and type checking validation
- Server startup and MCP protocol verification
- Tested against HAPI FHIR v4.0.1 with 146 available resources

### Documentation

- README with setup and usage instructions
- Quick start guide
- Prompt library with LLM interaction patterns
- Security and configuration documentation
- MIT license
