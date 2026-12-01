# Requirements Document

## Introduction

This feature remediates the 83 findings of the MCP Registry Publish Review (`.kiro/specs/mcp-registry-publish-review/review-report.md`, baseline commit `33b90a1`) so that `@fhir-mcp/server` (`packages/mcp-fhir-server`) can be published safely to npm and to the MCP Registry. The review found 6 Blocker, 15 High, 36 Medium and 26 Low findings.

Requirements are grouped by theme. Each requirement names the finding IDs it covers, so every finding stays traceable. Blockers and Highs are covered by individual requirements. Medium and Low findings are covered by grouped requirements. Findings marked Unverified in the review become confirmation requirements (Requirement 13).

Delivery order, as recommended by the review: (1) registry manifest, metadata and build (Requirements 1 and 2); (2) PHI and authorization Blockers with their tests (Requirements 3, 4 and 9); (3) transport, dependency and SDK upgrades before the first publish, because an npm version is immutable and `server.json` pins it (Requirements 5, 8); (4) remaining Medium and Low groups.

No requirement reproduces a real national identifier or contact detail. All identifiers in tests, comments and docs are synthetic placeholders.

## Glossary

- **Server**: The `@fhir-mcp/server` package in `packages/mcp-fhir-server`, including its stdio entry point (`src/index.ts`) and its HTTP transport (`src/http.ts`).
- **Registry**: The MCP Registry that reads `server.json` and verifies npm package ownership.
- **Manifest**: The `server.json` file at the repository root.
- **Tarball**: The archive produced by `npm pack` or `npm publish` for the Server.
- **PHI_Guard**: The component `phi-guard.ts` with the PHI classifier, authorization engine and masking engine.
- **Masking_Engine**: The structural masking component `phi-masking-engine.ts`.
- **Write_Tools**: The tools `fhir.create` and `fhir.update`.
- **Tool_Layer**: The handlers in `src/tools/` and the dispatchers in `index.ts` and `http.ts`.
- **Input_Validator**: The component `input-validator.ts`.
- **Audit_Logger**: The component `audit-logger.ts`.
- **Rate_Limiter**: The component `rate-limiter.ts`.
- **HTTP_Transport**: The HTTP and SSE server in `src/http.ts`.
- **Provider**: The upstream clients `fhir-provider.ts` and `terminology-provider.ts`.
- **Bridge**: The example package `packages/examples/http-bridge`.
- **Compose_File**: The file `docker-compose.yml`.
- **CI_Pipeline**: The workflow `.github/workflows/ci.yml`.
- **Release_Pipeline**: The workflow `.github/workflows/release.yml` and any publish job added to it.
- **Quality_Gate**: The command `npm test` with the coverage thresholds configured in `jest.config.js`.
- **NONE_Level_Type**: A resource type classified at PHI level NONE (`ValueSet`, `CodeSystem`, `StructureDefinition`, `CapabilityStatement` and other types of the NONE group).
- **Principal**: The authenticated identity bound to a request (from `identity.ts`).
- **Maintainer**: The person who owns the repository and the npm and registry accounts.
- **Canary**: The synthetic marker values used by the PHI test fixtures.
- **Finding**: One item of the review report, identified as B-n, H-n, M-n or L-n.

## Requirements

### Requirement 1: Registry manifest and package metadata

**User Story:** As a Maintainer, I want a valid manifest and complete package metadata, so that the Registry accepts the package and npm shows correct license and repository data.

Covers: B-1, B-2, H-4, M-2, M-3, M-5, L-1.

#### Acceptance Criteria

1. THE Manifest SHALL exist at the repository root with `$schema`, `name`, `description` of at most 100 characters, `version`, `repository`, and one `packages` entry of `registryType` `npm`, `identifier` `@fhir-mcp/server`, and `transport.type` `stdio` (B-1).
2. THE Manifest SHALL list the environment variables `FHIR_BASE_URL` (required), `FHIR_TOKEN`, `TERMINOLOGY_TOKEN`, `AUDIT_HASH_KEY` and `AUTH_TOKEN` (each marked secret), and `TERMINOLOGY_BASE_URL`, `PHI_MODE`, `ENABLE_AUDIT`, `MCP_SERVICE_PRINCIPAL_ID`, `MCP_SERVICE_PRINCIPAL_SCOPES` and `AUDIT_SINK` (B-1, H-1, M-8).
3. THE Manifest `version` and the package `identifier` version SHALL equal the `version` in `packages/mcp-fhir-server/package.json` (B-1, M-6).
4. THE Server `package.json` SHALL contain an `mcpName` equal to the Manifest `name` (B-2).
5. WHEN the Maintainer runs `mcp-publisher validate`, THE Manifest SHALL pass validation (B-1).
6. THE Server `package.json` SHALL declare `license` `MIT`, `repository` with `directory`, `publishConfig` with `access` `public` and registry `https://registry.npmjs.org/`, `keywords`, and `engines` (M-2, M-3).
7. THE root `package.json` `repository.url` SHALL equal the real GitHub repository URL (H-4).
8. THE Server package directory SHALL contain a `README.md` with install, `npx` usage, environment variable table, identity requirement for PHI reads and a link to the security document, and a copy of the MIT `LICENSE` (M-5).
9. WHERE the Server is intended for library use, THE Server `package.json` SHALL declare `types` (L-1).
10. WHEN `npm pack --dry-run -w @fhir-mcp/server` runs, THE output SHALL list `README.md` and `LICENSE` (M-5).

### Requirement 2: Build and tarball contents

**User Story:** As a Maintainer, I want the published tarball to contain only built runtime files, so that a publish from a clean checkout is usable and leaks no fixtures.

Covers: H-3, M-1, M-10, L-6.

#### Acceptance Criteria

1. WHEN `npm pack` or `npm publish` runs for the Server, THE Server `package.json` SHALL run the build first through a `prepublishOnly` or `prepack` script (H-3).
2. WHEN `npm pack --dry-run -w @fhir-mcp/server` runs on a clean checkout, THE output SHALL list `dist/index.js` (H-3).
3. THE build SHALL use a `tsconfig.build.json` that excludes `src/tests/**` and `src/test-http-integration.js` (M-1).
4. THE Server `files` list SHALL exclude `dist/tests`, `*.map` files and, unless library use is intended, `*.d.ts` files (M-1).
5. THE build SHALL set `removeComments` so that source comments do not ship (M-1, M-15).
6. THE Server `start:http` and `test:http` scripts SHALL run on Windows, macOS and Linux, using `cross-env` pinned to an exact version or an HTTP default in `http.ts` (M-10).
7. THE `test:http` script SHALL declare `eventsource` and `node-fetch` as devDependencies and SHALL remove the runtime `npm install` call (M-10).
8. THE Maintainer-approved Node support range SHALL be set identically in the `engines` fields and the CI matrix after the Node release schedule is checked (L-6).

### Requirement 3: Write-tool authorization and input validation

**User Story:** As a security reviewer, I want write tools and search inputs to be authorized and validated, so that no caller can write without permission or alter the upstream path or query.

Covers: B-4, M-19, M-20, M-23, M-24, M-26, L-14, L-19.

#### Acceptance Criteria

1. WHEN a Write_Tool is called, THE Tool_Layer SHALL require a resolved Principal holding the write permission before any Provider call (B-4).
2. WHEN a Write_Tool targets a RESTRICTED type, THE Tool_Layer SHALL require a separate grant and SHALL deny the call when the grant is absent (B-4).
3. WHEN `fhir.create` or `fhir.update` is called, THE Input_Validator SHALL require `args.resourceType` to be on the 20-type allow-list and equal to `args.resource.resourceType` (B-4).
4. IF `args.resourceType` differs from `args.resource.resourceType`, THEN THE Tool_Layer SHALL reject the call and SHALL leave the body type unchanged (B-4).
5. THE Provider SHALL validate resource types against `^[A-Z][A-Za-z]{1,63}$`, ids against the existing id pattern, and SHALL apply `encodeURIComponent` to every URL path segment (B-4).
6. IF a `resourceType` contains `..`, `/`, `?`, `#` or a leading `//`, THEN THE Provider SHALL reject the call before any network request (B-4).
7. WHEN a handler passes input to a Provider, THE Tool_Layer SHALL parse the input with one schema as the first statement of the handler, and SHALL return a fixed `Invalid arguments` message when `arguments` is missing or invalid (L-19).
8. THE Tool_Layer SHALL route all eight tools, including `fhir.capabilities` and the terminology tools, through one `SecurityMiddleware.processRequest` call with a shared context builder (M-20).
9. THE Input_Validator SHALL restrict `params` keys to the identifier pattern, restrict values to bounded strings, numbers or arrays, cap `_count` at 1000, and reject `_include`, `_revinclude`, `_has` and `_filter` unless an explicit option enables them (M-23).
10. THE Input_Validator SHALL validate each `elements` entry with `isValidElementParam` (M-23, M-26).
11. THE Provider SHALL build the read URL with `URLSearchParams` and SHALL validate `ifMatchVersionId` against `^[A-Za-z0-9\-_.]{1,64}$` (M-26).
12. THE Tool_Layer SHALL run the identity and scope check before validation, and the Input_Validator SHALL reject bodies above a configured size and depth before sanitisation (M-24).
13. THE Input_Validator SHALL return the sanitised copy it validates, or SHALL remove the unused sanitiser, and SHALL leave clinical text unaltered by SQL-style stripping (M-24).
14. THE Input_Validator SHALL remove the SQL deny-list from validation of FHIR REST parameters (M-23).
15. THE identity module SHALL accept one local scope spelling per grant, or SHALL reject `patient/*` and `user/*` prefixes until compartment enforcement exists, and the docs SHALL state that a Principal can read every patient the upstream credentials expose (M-19).
16. THE PHI_Guard SHALL construct the authorization engine with `allowEmergencyAccess` set to `false` and SHALL delete the unreachable emergency-grant code, or SHALL harden it before it is reachable (L-14).
17. THE input-validation test suite SHALL cover no identity, read-only identity, write identity, mismatched types and the path strings `../x`, `a/b`, `a?b`, `a#b` and `//host/x` (B-4).

### Requirement 4: PHI masking coverage

**User Story:** As a data-protection officer, I want every response path to be masked, so that no PHI reaches a client through NONE-level types, terminology expansion, search metadata or unlisted element names.

Covers: B-3, H-7, H-8, M-11, M-12, L-7, L-8, L-9, L-10, L-17.

#### Acceptance Criteria

1. WHEN a resource of a NONE_Level_Type is returned, THE PHI_Guard SHALL run the structural masking passes on the resource (B-3).
2. WHEN a NONE_Level_Type resource contains `contained`, `text.div` or attachment `data`, THE PHI_Classifier SHALL raise the resource to IDENTIFIABLE (B-3).
3. WHEN `terminology.expand` returns a result, THE Tool_Layer SHALL return only `url`, `version`, `expansion.total` and `contains[].system`, `code` and `display`, or SHALL send the reply through the masking path (B-3).
4. WHEN an IDENTIFIABLE resource is masked, THE Masking_Engine SHALL mask every object that has `value` plus `system`, `use` or `type`, at any depth outside a Coding (H-7).
5. WHEN an IDENTIFIABLE resource contains a Reference with `identifier` or `display` and without a `reference` string, THE Masking_Engine SHALL remove `identifier` and `display` (H-7).
6. WHEN an IDENTIFIABLE resource contains a string `value[x]`, `patientInstruction`, `conclusion`, `summary` or `notes`, THE Masking_Engine SHALL treat the string as free text (H-7).
7. THE Masking_Engine SHALL have golden tests for each H-7 probe case: `valueString`, component `valueString`, `patientInstruction`, `requisition`, `requester.identifier`, `basedOn.identifier` and `groupIdentifier` (H-7).
8. WHERE `PHI_MODE` is `trusted`, THE Server SHALL write a startup warning to stderr and an audit record that masking is disabled (H-8).
9. WHERE `PHI_MODE` is `trusted`, THE Server SHALL require a second acknowledgement variable before startup completes, or the published package SHALL not offer the mode (H-8).
10. THE README and the security document SHALL describe exactly what `trusted` disables, and the Manifest variable description SHALL describe `safe` as masking PHI and `trusted` as disabling masking (H-8).
11. WHEN `fhir.search` returns a reply, THE Tool_Layer SHALL omit `total` when any entry was suppressed, SHALL omit the upstream `next` link or rewrite the link to a server-side cursor, and SHALL include `suppressedCount` only for a Principal whose scope allows the type (M-11).
12. THE PHI classifier cache SHALL be bounded by size and TTL, or SHALL be removed, and SHALL use a digest of at least 128 bits as key (M-12).
13. THE Server SHALL delete `narrative-scrubber.ts` and the `scrub` policy from the published build, or SHALL expose and test the option through PHI_Guard (L-7).
14. THE README, the security document and the Manifest description SHALL describe the output as pseudonymised and SHALL not describe it as de-identified (L-8).
15. WHERE Safe Harbor is a goal, THE Masking_Engine SHALL generalise dates to year and SHALL remove `deceased*` and `multipleBirth*` (L-8).
16. THE PHI classifier SHALL exclude the top-level `id` from `hasDirectIdentifiers`, or the MINIMAL level and its docs SHALL be removed, and a test SHALL record the chosen behaviour for `Organization` (L-9).
17. THE PHI_Guard SHALL delete the public `maskResource` method and its helpers, or SHALL make the method delegate to the authorization engine (L-10).
18. IF selection of nested masking rules throws, THEN THE authorization engine SHALL apply the RESTRICTED rule set and a test SHALL cover a nested resource that makes the classifier throw (L-17).

### Requirement 5: HTTP transport hardening

**User Story:** As an operator, I want the HTTP transport to fail closed and survive malformed requests, so that no anonymous caller can read, hijack a session or stop the process.

Covers: H-1, H-2, M-17, M-25, M-30.

#### Acceptance Criteria

1. IF HTTP mode starts with an unset or empty `AUTH_TOKEN` and `ALLOW_UNAUTHENTICATED_HTTP` is not `true`, THEN THE HTTP_Transport SHALL exit with an error message (H-1).
2. IF `AUTH_TOKEN` is shorter than a documented minimum length, THEN THE HTTP_Transport SHALL exit with an error message (H-1).
3. THE HTTP_Transport SHALL bind to `127.0.0.1` by default and SHALL read the bind address from a documented `HOST` variable (H-1).
4. WHEN a request carries a `Host` or `Origin` header outside the configured allow-list, THE HTTP_Transport SHALL answer 403 (H-1).
5. THE README and the security document SHALL state the default bind address and the unauthenticated-mode behaviour (H-1).
6. THE HTTP_Transport SHALL wrap the whole request listener in `try`/`catch` that answers 400 or 500 and logs the error class only (H-2).
7. THE HTTP_Transport SHALL parse request URLs against the fixed base `http://localhost` (H-2).
8. WHEN `connect()` or `handlePostMessage()` rejects, THE HTTP_Transport SHALL answer an error status and keep serving (H-2).
9. WHEN a request carries the malformed `Host` header `a b`, THE HTTP_Transport SHALL answer an error status and a following `/healthz` request SHALL succeed (H-2).
10. THE HTTP_Transport SHALL register an `unhandledRejection` handler that logs the error class and keeps serving (H-2).
11. THE HTTP_Transport SHALL send `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` on every non-stream response (M-25).
12. WHEN a POST body is invalid JSON, THE HTTP_Transport SHALL answer a fixed `400 Bad Request` as `text/plain` and SHALL not echo the body (M-25).
13. THE HTTP_Transport SHALL send the security-header manager output on responses after the values are corrected, or SHALL remove the manager and the README claim of OWASP headers (M-25).
14. THE security-header manager SHALL omit `X-Healthcare-Compliant` and `X-PHI-Protection`, SHALL set `X-XSS-Protection` to `0` or omit the header, SHALL omit `preload` over HTTP, and SHALL emit CORS only for a configured allow-list (M-25).
15. THE HTTP_Transport SHALL cap the total number of sessions and the number per caller, SHALL close idle sessions, and SHALL send keep-alive comments (M-30).
16. WHEN a POST arrives for a session, THE HTTP_Transport SHALL require the same Principal or token fingerprint that opened the session (M-30).
17. THE HTTP_Transport SHALL compare `sha256(expected)` with `sha256(actual)` in constant time (M-30).
18. THE README and registry description SHALL state that one deployment runs as one service identity behind the caller's gateway, and the README SHALL remove the OAuth claims until token verification builds a per-caller user (M-17).
19. WHERE several `AUTH_TOKEN` values are configured, THE HTTP_Transport SHALL map each token to a distinct Principal (M-17).

### Requirement 6: Rate limiting and session identity

**User Story:** As an operator, I want rate limits that attach to a real connection and recover with time, so that anonymous callers cannot exhaust memory and one burst cannot lock out a shared identity.

Covers: M-18, M-22, L-15.

#### Acceptance Criteria

1. THE HTTP_Transport SHALL pass a stable per-connection id and the remote address to the Tool_Layer, and THE Tool_Layer SHALL use them for the compliance check, rate-limit key, IP bucket and audit correlation (M-18, L-15).
2. IF a call carries no connection id, THEN THE Tool_Layer SHALL reject the call (M-18).
3. THE Rate_Limiter SHALL bound `requestCounts` and `suspiciousActivity` with eviction, SHALL delete suspicion entries by age alone, and SHALL call `.unref()` on its cleanup timer (M-18, L-15).
4. THE Rate_Limiter SHALL decay the suspicion score by elapsed time when the score is read (M-22).
5. THE Rate_Limiter SHALL apply the burst heuristic per connection and SHALL enforce time-limited blocks (M-22).
6. WHEN 15 back-to-back calls arrive from one connection and 15 minutes then pass, THE Rate_Limiter SHALL allow the next call (M-22).
7. THE Rate_Limiter SHALL select the `phi_strict` bucket in `selectConfig` or SHALL delete the bucket (L-15).
8. THE `SecurityMiddleware.reset()` method SHALL clear both Rate_Limiter maps (L-15).
9. THE Rate_Limiter SHALL delete `emergencyBypass` and `handleEmergencyBypass` unless a caller and an authorization check are added (L-15, L-14).

### Requirement 7: Audit and logging integrity

**User Story:** As a compliance officer, I want audit records that identify the caller, contain no PHI and expose tampering, so that a write or read can be traced and reviewed.

Covers: H-9, H-10, M-8, M-13, M-14, M-15, M-21, L-11, L-12, L-16.

#### Acceptance Criteria

1. WHEN a tool call starts, THE Tool_Layer SHALL create one `traceId` and pass the `traceId` through the middleware, PHI_Guard and Audit_Logger (H-9).
2. THE Audit_Logger SHALL accept `userId` and `sessionId` in `logFhirOperation` and `logTerminologyOperation` and SHALL write them on every record (H-9).
3. WHEN a create and an update run with a Principal, THE Audit_Logger SHALL write records that share one `traceId` and one `userId` and carry the hashed resource id (H-9).
4. THE Input_Validator SHALL delete the validation cache, or SHALL bound the cache by size and TTL with a short digest as key and SHALL exclude results that hold a caller resource (H-10).
5. THE Audit_Logger SHALL call `resolveAuditHashKey()` in the constructor when audit is enabled (M-8).
6. IF `AUDIT_HASH_KEY` is set and shorter than 32 bytes, THEN THE Server SHALL exit at startup with an error message (M-8).
7. THE README and the security document SHALL document `AUDIT_HASH_KEY` with minimum length, encoding and random per-process default (M-8).
8. WHEN a handler catches an error, THE Tool_Layer SHALL pass `AuditLogger.errorClass(error)` as the audit `error` and SHALL return a fixed client message with at most an error class or HTTP status, at all ten sites listed in M-13 (M-13).
9. THE Audit_Logger SHALL accept an `error` string only when it matches `^[A-Za-z][A-Za-z0-9_.:-]{0,63}$` (M-13).
10. THE Audit_Logger SHALL constrain top-level `operation` to `^[a-z_]+(\.[a-z_]+)*$` with a maximum of 64 characters and SHALL log `(unknown_tool)` otherwise, and the dispatchers SHALL not echo the tool name in the thrown message (M-14).
11. THE Audit_Logger SHALL bound `userId` and `sessionId` with `boundString` (M-14).
12. THE audit-logger source comment SHALL contain only the synthetic Canary value or an obvious placeholder instead of any 9-digit identifier and its hash prefix, and the same SHALL apply to the security document and `lane-h-e2e.mjs` (M-15).
13. WHEN the Maintainer states the original identifier was real, THE Maintainer SHALL remove the identifier from git history before publish (M-15, Requirement 13).
14. THE Audit_Logger SHALL add a monotonic `seq` and a per-process `bootId` to every record (M-21).
15. WHERE an HMAC chain key is configured, THE Audit_Logger SHALL add an HMAC chain field to each record (M-21).
16. IF `ENABLE_AUDIT` is `false`, THEN THE Server SHALL write a startup warning and SHALL refuse Write_Tools (M-21).
17. THE security document SHALL state that audit completeness depends on the log collector (M-21).
18. THE Rate_Limiter and the middleware SHALL write abuse and emergency events through `AuditLogger.log` with allow-listed keys instead of `console.warn` (L-11).
19. THE structural guard test SHALL flag every `console.*` call outside `audit-logger.ts` and the startup banner (L-11).
20. THE Audit_Logger SHALL log `hasFilter` and `filterLength` instead of `filter`, and SHALL constrain `url`, `system` and `code` to a URL or code pattern before logging (L-12).
21. THE middleware SHALL delete the excessive-PHI-access stub or SHALL implement it with a bounded per-Principal counter (L-16).
22. WHEN the middleware flags an allowed request, THE Audit_Logger SHALL record `success: true` with a `flag` field and SHALL use UTC or a configured time zone for off-hours checks (L-16).

### Requirement 8: Dependency upgrades

**User Story:** As a Maintainer, I want current dependencies without known high advisories in the published tree, so that consumers do not inherit them.

Covers: H-5, H-6, L-4.

#### Acceptance Criteria

1. THE Server SHALL depend on the current 1.x `@modelcontextprotocol/sdk` with an exact version, after `index.ts` and `http.ts` are adapted (H-5).
2. THE HTTP_Transport SHALL use the SDK's current HTTP transport with host and origin validation (H-5, H-1).
3. THE Maintainer SHALL run `npm audit fix` as a separate reviewed lockfile change before the first publish (H-6).
4. THE Server SHALL upgrade `zod` together with the SDK upgrade (H-5, H-6).
5. WHEN `npm audit --omit=dev --audit-level=high --registry=https://registry.npmjs.org` runs for the Server tree, THE command SHALL exit 0 (H-6).
6. THE Maintainer SHALL schedule the breaking `@typescript-eslint` upgrade separately, and SHALL not block publishing on dev-only advisories (L-4).
7. WHEN a dependency upgrade is merged, THE Quality_Gate SHALL pass (H-5, H-6).

### Requirement 9: Tests and quality gate

**User Story:** As a Maintainer, I want a green, honest quality gate with coverage on the security-critical paths, so that regressions in PHI protection are caught before release.

Covers: H-12, H-13, M-16, M-33, L-22, L-23.

#### Acceptance Criteria

1. THE Quality_Gate SHALL pass with zero failing tests, and `test-baseline.json` `knownFailures` SHALL be empty (H-12).
2. THE Server SHALL resolve each of the 8 known failures by fixing the code or the test, and the Maintainer SHALL record the Organization policy decision (H-12, L-9).
3. THE `jest.config.js` coverage thresholds SHALL be set per directory or file at levels the suite meets and SHALL raise to 80 percent for `src/security/**` and `src/http.ts` (H-12, H-13).
4. THE README and the security document SHALL quote test counts that match the current run, or SHALL omit the counts (H-12).
5. THE test suite SHALL include an `http.ts` test over a loopback port covering auth on and off, bad `Host` and session reuse (H-13).
6. THE test suite SHALL include tests for identity and Write_Tools, the Providers against a stub server (redirect, oversized body, timeout, hostile ids), terminology tool error replies and Rate_Limiter keys and blocks (H-13).
7. THE test suite SHALL include a response-path suite using the real `PhiGuard`, `SecurityMiddleware` and `AuditLogger` that plants the Canary in NONE_Level_Type carriers, a `terminology.expand` reply and a search with `total` and `next`, and asserts absence from the reply and the audit output (H-13, B-3, M-11).
8. THE test suite SHALL include handler-level tests that run `handleRead`, `handleSearch` and `handleCreate` against a stub Provider and assert on the final client payload and audit record (M-33).
9. THE golden corpus SHALL run its five `permissive` cases through `path: guard`, `mode: safe` with the matching user, and SHALL add an anonymous-caller case and a NONE_Level_Type carrier case (M-16).
10. THE golden corpus comments and the harness comments SHALL state that the corpus records no leak and that any `true` in `canaryLeaks` is a regression (M-16, L-13).
11. THE authorization engine SHALL call `.unref()` on its cleanup interval or expose `dispose()`, and `jest.config.js` SHALL drop `forceExit` (L-22).
12. THE Tool_Layer SHALL replace `any` in tool handler signatures with schema-inferred types, and the lint rule `no-explicit-any` SHALL be an error for `src/tools` and `src/security` (L-23).

### Requirement 10: CI and release pipeline

**User Story:** As a Maintainer, I want a protected pipeline that tests, checks and publishes the package, so that releases are repeatable and reviewed.

Covers: H-14, H-15, M-34, M-35, M-36, L-24, L-25, L-26.

#### Acceptance Criteria

1. WHEN a version tag is pushed, THE Release_Pipeline SHALL run `npm ci`, typecheck, test typecheck, build, lint and the Quality_Gate before any publish step (H-15).
2. THE Release_Pipeline SHALL either call `ci.yml` through `workflow_call` with `needs:` or repeat its checks (H-15).
3. THE Release_Pipeline SHALL omit the network smoke script `test-basic-functionality.js` (H-15, L-24).
4. WHEN the checks pass, THE Release_Pipeline SHALL run `npm publish -w @fhir-mcp/server --access public` and then a version-pinned `mcp-publisher` verified by its Sigstore bundle, `mcp-publisher validate`, `login github-oidc` and `publish` (H-14).
5. THE Release_Pipeline SHALL read the npm token from a protected environment secret and SHALL request `id-token: write` on the publish job only (H-14, M-35).
6. THE CI_Pipeline SHALL include a pull-request dry-run job with `npm pack --dry-run` and `mcp-publisher validate` (H-14, M-36).
7. THE Release_Pipeline SHALL fail unless the tag equals `v` plus the version in `packages/mcp-fhir-server/package.json` and in the Manifest (M-34).
8. THE Release_Pipeline SHALL fail unless the tagged commit is an ancestor of `origin/main` (M-34).
9. THE Release_Pipeline SHALL run publish in a protected environment with required reviewers and SHALL set `concurrency: release` (M-34).
10. THE Release_Pipeline SHALL use `gh release create` or `softprops/action-gh-release` and `actions/upload-artifact@v4` (M-35).
11. THE CI_Pipeline and Release_Pipeline SHALL declare `permissions` with `contents: read` by default (M-35).
12. THE Release_Pipeline SHALL pass the tag through `env:` and SHALL validate it against `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$` (M-35).
13. THE Release_Pipeline SHALL pin third-party actions to commit SHAs (M-35).
14. THE Release_Pipeline SHALL fail on empty changelog notes and SHALL use a random `$GITHUB_OUTPUT` delimiter or `body_path` (M-6).
15. THE CI_Pipeline SHALL run `npm audit --omit=dev --audit-level=high` and a pack check that asserts `dist/index.js` is listed and no `dist/tests/` entry exists (M-36).
16. THE Release_Pipeline SHALL publish with `--provenance` (M-36).
17. WHERE the repository host supports secret scanning, THE Maintainer SHALL enable secret scanning with push protection (M-36).
18. THE CI_Pipeline SHALL move the network smoke step to a scheduled or manual workflow, or SHALL mark the step `continue-on-error: true` (L-24).
19. THE CI_Pipeline `push.branches` SHALL include the integration branch pattern, or the docs SHALL state that pull-request runs apply (L-25).
20. THE release notes SHALL point at the npm package and the Manifest name, and the release artifact SHALL be the `npm pack` tarball (L-26).

### Requirement 11: Documentation and licensing

**User Story:** As a consumer, I want docs that match the code, so that I can judge the security posture and configure the Server correctly.

Covers: M-6, M-7, M-8, L-2, L-3, L-13.

#### Acceptance Criteria

1. THE Server SHALL read its version from `package.json` in `index.ts` and `http.ts` (M-6).
2. THE `CHANGELOG.md` SHALL contain a dated entry for the published version with the Unreleased notes moved under it (M-6).
3. THE security document SHALL set the status lines of issues 1, 2 and 3 to fixed with a lane or commit reference, and SHALL keep issue 4 as undecided (M-7).
4. THE security document line that describes the authorization catch SHALL name the tool-layer catches after Requirement 7 is complete (L-13).
5. THE four documents that link to `SECURITY.md#known-open-security-issues` SHALL link to an existing anchor (L-2).
6. THE README and `docs/AI_INTEGRATION.md` SHALL list all six rate-limit buckets, SHALL cite files without line numbers in prose, and SHALL mark sample version strings as placeholders (L-3).
7. THE README and the security document SHALL state that `fhir.create` and `fhir.update` send data to the configured upstream, and that the default upstream is a public demo server unless Requirement 12 changes the default (M-28).

### Requirement 12: Providers and upstream configuration

**User Story:** As an operator, I want upstream clients that refuse unsafe targets and shapes, so that a misconfiguration or hostile upstream cannot redirect traffic or exhaust memory.

Covers: M-27, M-28, M-29, L-18.

#### Acceptance Criteria

1. THE Provider SHALL set `maxRedirects` to `0`, or SHALL refuse an origin change in `beforeRedirect` (M-27).
2. THE Provider SHALL set `maxContentLength` and `maxBodyLength` to at most 5 MB (M-27).
3. IF `FHIR_BASE_URL` is unset and `FHIR_ALLOW_PUBLIC_DEMO` is not `true`, THEN THE Server SHALL exit at startup with an error message (M-28).
4. IF a token is set and the matching base URL is a built-in default, THEN THE Server SHALL exit at startup with an error message (M-28).
5. THE Server SHALL parse `FHIR_BASE_URL` and `TERMINOLOGY_BASE_URL` with `new URL()` at startup (L-18).
6. IF a base URL uses `http:` for a non-loopback host and `ALLOW_INSECURE_UPSTREAM` is not `true`, THEN THE Server SHALL exit at startup with an error message (L-18).
7. IF a base URL contains embedded credentials, THEN THE Server SHALL exit at startup with an error message, and the startup banner SHALL print only `origin` plus `pathname` (L-18).
8. WHEN an expansion has no `contains`, THE `terminology.expand` handler SHALL return a total of `0` (M-29).
9. WHEN a CapabilityStatement resource entry has no `interaction`, THE `fhir.capabilities` handler SHALL treat the entry as having an empty list (M-29).
10. WHEN a lookup property has `valueBoolean: false` or `valueInteger: 0`, THE `terminology.lookup` handler SHALL return the value (M-29).
11. THE test suite SHALL include one test per M-29 case (M-29, H-13).

### Requirement 13: Confirmations of unverified items

**User Story:** As a Maintainer, I want unverified review items confirmed or decided before publishing, so that the publish does not fail or expose data on an unchecked assumption.

Covers: M-4, L-5, B-2, M-3, M-15; the `package-lock.json` difference noted in the review report.

#### Acceptance Criteria

1. THE Maintainer SHALL confirm that the npm scope `@fhir-mcp` exists and that the publishing account holds publish rights, or SHALL rename the package and update the Manifest `identifier` (M-4).
2. THE Maintainer SHALL confirm the GitHub account or organisation that authenticates to the Registry and SHALL set the `mcpName` namespace accordingly, using a PAT or GitHub OIDC for an organisation namespace (B-2).
3. THE Maintainer SHALL inspect `.claude/settings.local.json` and SHALL confirm that the file holds no token or private path (L-5).
4. WHEN `.claude/settings.local.json` holds private data or is not intended for sharing, THE Maintainer SHALL untrack the file and add it to `.gitignore` (L-5).
5. THE Maintainer SHALL confirm whether the 9-digit identifier in the audit-logger comment came from a real person, and SHALL record the answer in the pull request description without reproducing the identifier (M-15).
6. THE Maintainer SHALL confirm whether the `package-lock.json` change observed in the review is intentional, and SHALL restore the file with `git checkout -- package-lock.json` when the change is not intentional.
7. THE Maintainer SHALL confirm that the publishing machine or runner uses `https://registry.npmjs.org` (M-3).
8. THE Maintainer SHALL fetch the `server.json` JSON schema and SHALL confirm the required fields of the Manifest before publishing (B-1).
9. THE Maintainer SHALL re-check the Registry documentation pages listed in the review report at publish time, because the Registry is in preview (B-1).
10. THE Maintainer SHALL confirm the repository default `GITHUB_TOKEN` permission and branch protection settings (M-35).
11. THE Maintainer SHALL run the root `npm run lint` and `npm run typecheck` in the CI form and the `test:e2e` and `test:http` scripts once, and SHALL record the result (review Unverified items).

### Requirement 14: HTTP bridge example and Compose file

**User Story:** As a Maintainer, I want the example bridge and Compose file to be safe or clearly unsupported, so that no example exposes PHI or commits a credential.

Covers: B-5, B-6, H-11, M-9, M-31, M-32, L-20, L-21.

#### Acceptance Criteria

1. THE Bridge SHALL require a bearer token or API key on every route except `/health`, and SHALL exit at startup when no token is set (B-5).
2. THE Bridge SHALL remove `MCP_SERVICE_PRINCIPAL_ID` and `MCP_SERVICE_PRINCIPAL_SCOPES` from the child environment unless the Bridge authenticated the caller (B-5).
3. THE Bridge SHALL remove the custom `Access-Control-*` headers and SHALL let `cors` allow only configured origins with no wildcard default (B-5).
4. THE Bridge SHALL bind to `127.0.0.1` by default (B-5).
5. THE root `Dockerfile` default `CMD` SHALL run the stdio Server, and the Bridge README SHALL mark the Bridge as an unsupported example not safe for PHI (B-5).
6. THE Compose_File SHALL use `${REDIS_PASSWORD:?REDIS_PASSWORD must be set}` for the Redis password, or SHALL remove the unused `redis` service (B-6).
7. THE Maintainer SHALL treat the previous default Redis password as public and SHALL not reuse the value (B-6).
8. THE Bridge SHALL key rate limits on the authenticated identity or the socket address, SHALL hash header values before use as keys, and SHALL set `trust proxy` only from configuration that names the proxy (H-11).
9. THE Bridge SHALL give each limiter its own store with its own window and prefix (H-11).
10. WHEN 120 calls arrive with a different `X-API-Key` each from one socket, THE Bridge SHALL limit the calls by socket address (H-11).
11. THE Bridge SHALL refresh the lockfile with `npm audit fix` for `proxy-addr`, `body-parser`, `path-to-regexp`, `qs` and `validator`, and SHALL pin a patched `express` 4.x (M-9).
12. THE Bridge SHALL treat every `NODE_ENV` except an explicit `development` as production, SHALL not return `stack`, SHALL return field names only in validation details and SHALL not echo `originalUrl` (M-31).
13. THE Bridge SHALL remove the generic `/tools/:toolName` route or SHALL restrict the route to an allow-list of read-only tools with the middleware of the named routes (M-32).
14. THE Bridge SHALL trust `X-Forwarded-Proto` only when `trust proxy` names a real proxy, and SHALL make `REQUIRE_HTTPS` an effective switch (M-32).
15. THE Bridge SHALL accept the Server's argument shape or SHALL map FHIR fields into `params`, SHALL send `initialize` once at startup, and SHALL fail pending requests and restart with back-off when the child exits (L-20).
16. THE Bridge `package.json` and every other example package `package.json` SHALL declare `private: true` (L-21).

### Requirement 15: Traceability and completion

**User Story:** As a reviewer, I want proof that every finding is closed, so that the publish decision rests on evidence.

Covers: all findings B-1 to B-6, H-1 to H-15, M-1 to M-36, L-1 to L-26.

#### Acceptance Criteria

1. THE remediation SHALL include a traceability table that maps each of the 83 finding IDs to the requirement, change and test that closes the finding.
2. WHEN all Blocker and High findings are closed, THE Maintainer SHALL re-run the review evidence commands and SHALL record a Publish-Readiness Verdict of PASS or the remaining Blockers.
3. IF a finding is accepted without a fix, THEN THE traceability table SHALL record the reason, the approver and the downgraded severity.
4. WHEN a Medium or Low finding is deferred, THE traceability table SHALL record the finding as deferred with a follow-up reference.
5. WHEN the remediation finishes, THE working tree SHALL contain no 9-digit identifier, phone-shaped string or credential-shaped value in source, tests, docs or comments.
6. WHEN the remediation finishes, THE `npm pack --dry-run -w @fhir-mcp/server` output SHALL list only runtime modules, `package.json`, `README.md` and `LICENSE`.
