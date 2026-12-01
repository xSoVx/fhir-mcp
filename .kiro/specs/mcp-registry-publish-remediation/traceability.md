# Traceability: MCP Registry Publish Remediation

Maps all 83 findings of `.kiro/specs/mcp-registry-publish-review/review-report.md` (baseline `33b90a1`) to requirement clauses, tasks, changes and closing evidence. It satisfies Requirement 15 clauses 1 to 4.

Evidence names files and tests only. No line numbers, no identifier, phone or credential values. All paths are relative to the repository root; `S/` means `packages/mcp-fhir-server/src/`, `T/` means `packages/mcp-fhir-server/src/tests/`.

## How to read the status

| Status | Meaning |
|---|---|
| Fixed | The change is in the working tree and a named test or command evidences it. |
| Fixed + Maintainer action | The code or config change is done, but closing the finding also needs a person (see Maintainer actions). |
| Accepted deviation | The requirement is met differently or only in part. Reason is recorded below. |
| Maintainer action | Nothing in the repository can close it. |
| Open | Not done. Deferred or residual, with a follow-up. |

Important caveats that apply to every row:

- Nothing is committed. `git log` still ends at the baseline `33b90a1`; every change is an uncommitted working-tree modification. The `package-lock.json` change is therefore not a separate reviewed commit (Req 8.3, 13.6).
- The workflows (`ci.yml`, `release.yml`, `smoke.yml`) have never run on GitHub. Rows that depend on them are verified by reading the files, not by a run.
- Approvers: no approver is recorded anywhere in the repository for any accepted deviation. The "Approver" cells below read "none recorded" and the severity shown is a proposal for the Maintainer to ratify (Req 15.3).

## Evidence run (Req 15.2)

Run on the current working tree on Windows, Node via the repo toolchain. Registry for audits: `https://registry.npmjs.org`.

| Command | Result |
|---|---|
| `npm run build -w @fhir-mcp/server` | exit 0 |
| `npm run typecheck -w @fhir-mcp/server`, `typecheck:tests`, root `npm run typecheck` | exit 0 |
| `npm run lint` (root, CI form) | 0 errors, 153 warnings |
| `npm run lint -w @fhir-mcp/server` | 0 errors, 133 warnings (`no-explicit-any` is an error in `src/tools` and `src/security`; warnings remain elsewhere) |
| `npm test -w @fhir-mcp/server` | 59 suites, 666 tests, all passed; coverage thresholds met (all files: statements 91.86, branches 84.05, functions 95.16, lines 92.69) |
| `npm run test:gate -w @fhir-mcp/server` | 666/666 passed, 0 known failures, 0 regressions |
| `npm test -w @fhir-mcp/http-bridge` | 16/16 passed |
| `npm run test:publish-readiness` | 14/14 passed |
| `npm pack --dry-run -w @fhir-mcp/server` | exit 0, 61 files: `dist/index.js`, `README.md`, `LICENSE`, `package.json`, runtime modules and their `.d.ts`; no `dist/tests`, no `*.map` (see D10) |
| `npm audit --omit=dev --audit-level=high` (server workspace and root) | exit 0, 0 vulnerabilities |
| `npm audit` (including dev tools) | exit 1, 6 high, all in the dev-only `minimatch` / `@typescript-eslint` 6.x chain (see D9) |
| `npm run verify:publish` | exit 1: pack contents PASS, version and name agreement PASS, no identifier/phone/credential strings PASS, `.claude/settings.local.json` untracked FAIL (still tracked; Maintainer action) |
| Not run | `test:e2e`, `test:http` (Req 13.11, Maintainer), `mcp-publisher validate` (no binary here; runs in CI and release), any GitHub workflow |

### Publish-Readiness Verdict (Req 15.2)

**Code Blockers: none remaining. All six original Blockers (B-1 to B-6) are fixed in the working tree. Publish gate: NOT YET CLEARED.**

Before tagging, these must happen (details under Maintainer actions): commit and review the changes, untrack `.claude/settings.local.json` (the one failing `verify:publish` check), confirm the `@fhir-mcp` scope and the GitHub namespace (B-2, M-4), set up the protected `mcp-registry-publish` environment and `NPM_TOKEN`, and decide history cleanup and Redis password rotation. Until those are done, `npm run verify:publish` exits 1 and the verdict is conditional, not a clean PASS.

## Known deviations and residuals

| ID | Deviation | Reason and evidence | Findings | Approver | Proposed severity |
|---|---|---|---|---|---|
| D1 | Req 8.2 asks for the SDK's current HTTP transport. The server still uses `SSEServerTransport` with its own Host and Origin allow-list (`S/http-listener.ts`: `isAllowedHost`, `isAllowedOrigin`, `ALLOWED_HOSTS`, `ALLOWED_ORIGINS`). | The SSE transport is deprecated in the SDK; moving to Streamable HTTP changes the wire protocol for clients. Migration is a follow-up. The rebinding risk behind H-1 is covered by the own allow-list (`T/http-allowlist.property.test.ts`, `T/http-loopback.test.ts`). | H-5, H-1 | none recorded | Low (residual: deprecated transport) |
| D2 | Req 4.3 words the projection as `expansion.total`. `projectExpansion` returns `url`, `version`, a top-level `total`, and `contains[]` (`system`, `code`, `display`). | Same data, flatter shape; `total` is 0 when `contains` is absent. Covered by `T/m29-edge-cases.test.ts` and `T/response-path.test.ts`. Requirement wording and code differ. | B-3, M-29 | none recorded | none (wording) |
| D3 | `zod` moved to a new major (exact `4.6.7`) together with SDK `1.32.2`. | Req 8.4 asks for a joint upgrade; the audit fix for `zod` was only offered as the breaking major (H-6). Typecheck, lint and 666 tests pass. Consumers that import `zod` types from this package are the residual risk. | H-5, H-6 | none recorded | none |
| D4 | Issue 4 / Organization policy (a bare top-level `id` is not a direct identifier; `Organization` stays MINIMAL) is recorded in code, `test-baseline.json` and a classifier test but **not ratified**. `docs/SECURITY.md` still says "undecided, deliberately". | Req 11.3 requires issue 4 to stay undecided in the docs. The Maintainer must approve or change it (checklist item 10). | H-12, L-9 | none recorded | Low |
| D5 | Coverage detail. Req 9.3 is met at directory level: `src/security/` and `src/http.ts` thresholds are 80 on all four metrics and pass. Several single files are below 80 on at least one metric: `security-middleware.ts` (statements 77.2, branches 73.7), `identity.ts` (branches 72.7), `phi-guard.ts` (branches 61.5), `security-gate.ts` (branches 69.6). `src/tools/` thresholds are branches 58, functions 64, lines 80, statements 77; `http-listener.ts` branches 75; `session-registry.ts` has no threshold entry (it measures 100). | The requirement names `src/security/**` and `src/http.ts` only. The directory floors are honest but not a per-file guarantee. | H-12, H-13 | none recorded | Low |
| D6 | Req 7.18: the "emergency events" half is removed, not just unreachable. Task 16.8 deleted `isEmergencyAccess`, its compliance branch and the `emergency_access_attempt` audit event from `S/security/security-middleware.ts`, so there is no emergency event to log (Req 3.16, 6.9). The abuse-event half is real and covered by `T/console-guard.test.ts`. | No emergency code path exists. | L-11 | none recorded | none |
| D7 | Closed by task 16.8. Removed: `isEmergencyAccess` in the `SecurityMiddleware` context type, its compliance check, the `emergency_access_attempt` event and the off-hours exemption keyed on it (`S/security/security-middleware.ts`); the `emergency` rate-limit bucket and its operation-name selection (`S/security/rate-limiter.ts`); the `emergencyAccess` audit allow-list key (`S/security/audit-logger.ts`). Before removal, a search of production code found nothing that set `isEmergencyAccess`. The only bucket selection was the name check inside `selectConfig`. Operations with `emergency` in their name now use the `default` bucket (`T/rate-limiter.test.ts`, "has no emergency bucket"). Off-hours IDENTIFIABLE access is still flagged, with `success: true` and a `flag` field (`T/console-guard.test.ts`). The built-in bucket count is now five (`default`, `search`, `phi_access`, `write`, `ip_based`), plus `phi_strict` registered by both entry points. Docs were updated to match. `allowEmergencyAccess: false` stays as a literal type field in `S/types/phi-types.ts` (Req 3.16). | Req 3.16 and 6.9 are met with no residual emergency code in `S/security/`. | L-14 | none recorded | none (closed) |
| D8 | `AuditLogger.generateTraceId` still uses `Math.random`. | It is only a fallback when a caller supplies no `traceId`. The security gate mints one with `randomUUID` per request, so request records use the UUID. The id is a correlation label, not a secret. | H-9 | none recorded | Low |
| D9 | Dev-only advisories are deferred: 6 high in the `minimatch` chain through `@typescript-eslint` 6.x. | Req 8.6 allows this. The fix is a breaking `@typescript-eslint` upgrade. No follow-up issue exists yet; the Maintainer should open one. | L-4 | none recorded | Low |
| D10 | The tarball ships `*.d.ts` files, but `package.json` declares no `types` field. | Req 1.9 (declare `types`) applies only where library use is intended; Req 2.4 permits dropping `.d.ts`. Req 15.6 says "runtime modules only", which `.d.ts` strictly exceed. Either add `types` or exclude `*.d.ts` from `files`. | L-1, M-1 | none recorded | Low |
| D11 | Narrowed. `npm audit --omit=dev --audit-level=high` and the `dist/tests` pack assertion now also run as steps of the `ci.yml` `test` job, which `release.yml` reuses through `workflow_call` (the `checks` job gates `publish`). They remain in the pull-request job `publish-dry-run` too. Residual: `npm run verify:publish` is not run on the release path, and the dry-run job verifies `mcp-publisher` by SHA-256 only (the release job also checks the Sigstore bundle). | Req 10.15 is met on both the pull-request and release paths by read-through (YAML parses; never run on GitHub). `verify:publish` is left out of release on purpose: it fails until the Maintainer untracks `.claude/settings.local.json`, and it checks the working tree rather than the tagged artifact. Add it to the `verify` job if the Maintainer wants that gate. The audit step needs registry access and exits non-zero on a new high advisory, which would block a tag. | M-36, H-14 | none recorded | Low |

## Maintainer actions

| # | Action | Findings | Checklist item |
|---|---|---|---|
| 1 | Confirm GitHub namespace and set `mcpName` and `server.json` `name` accordingly; choose PAT or OIDC for an organisation namespace. | B-2 | 1 |
| 2 | Confirm the `@fhir-mcp` npm scope exists and the publishing account has rights, or rename the package. | M-4 | 2 |
| 3 | Create the protected `mcp-registry-publish` environment (required reviewers, tag-restricted) and set the `NPM_TOKEN` secret there. | H-14, M-34 | 3 |
| 4 | Confirm the publishing machine or runner uses `https://registry.npmjs.org` (the local npm config still points to a mirror; `publishConfig` covers `npm publish`). | M-3 | 4 |
| 5 | State whether the previously committed 9-digit value belonged to a real person (answer only "real" or "not real"). If real, rewrite git history before publishing. The repository does not rewrite history. | M-15 | 5 |
| 6 | Treat any Redis default password that was ever committed as public. Rotate any instance that used it. It remains in git history. | B-6 | 6 |
| 7 | Inspect, then `git rm --cached .claude/settings.local.json` and commit. The `.gitignore` entry already exists. `verify:publish` stays red until done. | L-5 | 7 |
| 8 | Decide whether the `package-lock.json` change is intentional. It is a large uncommitted diff. | Req 13.6 | 8 |
| 9 | Enable secret scanning with push protection. | M-36 | 9 |
| 10 | Ratify or change the Organization / issue 4 policy. | L-9, H-12 (D4) | 10 |
| 11 | Fetch the `server.json` schema, run `mcp-publisher validate`, and re-read the Registry docs on publish day. | B-1 | 11, 12 |
| 12 | Confirm default `GITHUB_TOKEN` permission and branch protection on `main`. | M-35, M-34 | 13 |
| 13 | Run and record `test:e2e` and `test:http` once. Root `lint` and `typecheck` were run here (exit 0) but the Maintainer should record them. | Req 13.11 | one-time runs |
| 14 | Commit the work and review it. Open a follow-up issue for the Streamable HTTP migration (D1) and the `@typescript-eslint` upgrade (D9). | H-5, L-4 | none |

## Findings

Columns: Requirement clauses, task, changed files, closing evidence (tests or commands), status.

### Blocker

| ID | Requirement | Task | Changed files | Closing evidence | Status |
|---|---|---|---|---|---|
| B-1 | 1.1, 1.2, 1.3, 1.5 | 1.1 | `server.json`, `scripts/sync-manifest-version.mjs`, `scripts/verify-publish-readiness.mjs` | `verify:publish` version and name check PASS; `scripts/verify-publish-readiness.test.mjs`; `mcp-publisher validate` not run locally (CI and release run it) | Fixed + Maintainer action (schema fetch, validate, docs recheck: items 11) |
| B-2 | 1.4 | 1.2 | `packages/mcp-fhir-server/package.json` (`mcpName`) | `verify:publish` checks `mcpName` equals `server.json` name | Fixed + Maintainer action (confirm namespace: item 1) |
| B-3 | 4.1, 4.2, 4.3 | 4.1, 4.3, 4.7 | `S/security/phi-guard.ts`, `S/security/phi-classifier.ts`, `S/security/phi-authorization-engine.ts`, `S/tools/terminology-tools.ts` | `T/response-path.test.ts`; `T/phi-classifier-structure-aware.property.test.ts`; `T/phi-masking-leak-prevention.property.test.ts`; golden cases `none-level-carrier`, `anonymous-caller-patient` run by `T/golden-corpus.test.ts` | Fixed (wording deviation D2) |
| B-4 | 3.1 to 3.6, 3.17 | 3.1, 3.3, 3.8, 3.9 | `S/tools/security-gate.ts`, `S/tools/fhir-tools.ts`, `S/providers/url-safety.ts`, `S/providers/fhir-provider.ts`, `S/security/input-validator.ts`, `S/security/identity.ts` | `T/write-authorization-matrix.test.ts`; `T/security-gate.test.ts`; `T/write-tool-type-validation.property.test.ts`; `T/url-safety-path.property.test.ts` | Fixed |
| B-5 | 14.1 to 14.5 | 11.9, 11.10 | `packages/examples/http-bridge/src/{app,config,index,mcp-bridge}.ts`, `src/security/{auth,headers}.ts`, `packages/examples/http-bridge/README.md`, `Dockerfile` | Bridge tests: "only /health is reachable without credentials", "startup config: missing or short token is rejected", "CORS allows only configured origins...", "service principal is stripped unless the caller is authenticated"; Dockerfile default `CMD` runs the stdio server | Fixed |
| B-6 | 14.6, 14.7 | 11.10 | `docker-compose.yml` (the `redis` service is removed; no Redis password reference remains in tracked files) | `git grep` for the variable name returns nothing | Fixed + Maintainer action (old default stays in git history and is public: item 6) |

### High

| ID | Requirement | Task | Changed files | Closing evidence | Status |
|---|---|---|---|---|---|
| H-1 | 5.1 to 5.5 | 7.2 | `S/http-listener.ts`, `S/http.ts`, `README.md`, `docs/SECURITY.md`, `server.json` | `T/http-loopback.test.ts`; `T/http-listener.test.ts`; `T/http-allowlist.property.test.ts` | Fixed (transport deviation D1) |
| H-2 | 5.6 to 5.10 | 7.2, 7.5 | `S/http-listener.ts`, `S/http.ts` | `T/http-request-handler-resilience.property.test.ts` (includes the malformed `Host` then `/healthz` case); `T/http-faults.test.ts`; `T/http-lifecycle.test.ts` | Fixed |
| H-3 | 2.1, 2.2 | 1.3 | `packages/mcp-fhir-server/package.json` (`prepublishOnly`, `build`) | `npm pack --dry-run` lists `dist/index.js` (61 files) | Fixed |
| H-4 | 1.7 | 1.2 | `package.json` (`repository.url`) | Value is the real GitHub URL (checked by reading the file) | Fixed |
| H-5 | 8.1, 8.2, 8.4, 8.7 | 7.1 | `packages/mcp-fhir-server/package.json` (SDK `1.32.2`, `zod` `4.6.7`, exact pins), `S/index.ts`, `S/http.ts`, `package-lock.json` | Build, typecheck, 666 tests pass; server prod audit exit 0 | Accepted deviation (D1 transport, D3 zod major) |
| H-6 | 7.12, 8.3, 8.5 | 7.12 | `package-lock.json`, dependency ranges | `npm audit --omit=dev --audit-level=high` exit 0 for server and root | Fixed (lockfile change is uncommitted and not isolated, Req 8.3) |
| H-7 | 4.4 to 4.7 | 4.4, 4.6 | `S/security/phi-masking-engine.ts`, `S/types/phi-types.ts` | `T/phi-h7-golden.test.ts` (one test per probe case); `T/phi-structural-passes.test.ts`; `T/phi-masking-leak-prevention.property.test.ts` | Fixed |
| H-8 | 4.8, 4.9, 4.10 | 4.14, 11.8 | `S/startup-config.ts`, `S/index.ts`, `S/http.ts`, `README.md`, `docs/SECURITY.md`, `server.json` | `T/startup-config.test.ts` ("validateStartup (PHI_MODE)", `PHI_TRUSTED_MODE_ACK` required) | Fixed |
| H-9 | 7.1, 7.2, 7.3 | 9.1, 9.4, 9.5 | `S/security/audit-logger.ts`, `S/tools/security-gate.ts`, `S/tools/fhir-tools.ts`, `S/tools/terminology-tools.ts` | `T/audit-correlation.property.test.ts`; `T/audit-correlation.test.ts` | Fixed (D8 fallback id) |
| H-10 | 7.4 | 3.4 | `S/security/input-validator.ts` | Validation cache removed; `clearCache()` is an empty method; `T/input-validator.test.ts` | Fixed |
| H-11 | 14.8, 14.9, 14.10 | 11.9 | `packages/examples/http-bridge/src/security/rate-limiting.ts`, `src/app.ts` | Bridge tests: "120 calls with a different X-API-Key each are limited by socket address", "each route has its own limiter store", "X-Forwarded-Proto is honoured only when trust proxy names the proxy" | Fixed |
| H-12 | 9.1 to 9.4 | 6.1, 6.5, 11.8 | `packages/mcp-fhir-server/test-baseline.json` (`knownFailures` empty), `jest.config.js`, `S/tests/*`, docs | `test:gate`: 666/666, 0 known failures, 0 regressions; coverage thresholds pass | Fixed (D4 policy unratified, D5 coverage detail) |
| H-13 | 9.5 to 9.8 | 6.2, 7.8, 11.4 | New suites in `S/tests/` | `T/http-loopback.test.ts`; `T/write-authorization-matrix.test.ts`; `T/providers-stub-server.test.ts`; `T/response-path.test.ts`; `T/rate-limiter.test.ts`; `T/m29-edge-cases.test.ts` | Fixed (D5) |
| H-14 | 10.4, 10.5, 10.6, 10.16 | 11.6, 11.7 | `.github/workflows/release.yml`, `.github/workflows/ci.yml` | Read-through only: publish job with `--provenance`, pinned `mcp-publisher` with Sigstore check, `validate`, `login github-oidc`, `publish`; PR dry-run job. Never run on GitHub | Fixed + Maintainer action (environment and `NPM_TOKEN`: item 3; D11 narrowed) |
| H-15 | 10.1, 10.2, 10.3 | 11.7 | `.github/workflows/release.yml` | `checks` job calls `ci.yml` (typecheck, test typecheck, build, lint, `test:gate`); smoke script absent from release | Fixed |

### Medium

| ID | Requirement | Task | Changed files | Closing evidence | Status |
|---|---|---|---|---|---|
| M-1 | 2.3, 2.4, 2.5 | 1.3 | `packages/mcp-fhir-server/tsconfig.build.json`, `package.json` (`files`) | Pack lists no `dist/tests` or `*.map`; `removeComments` set | Fixed (D10: `.d.ts` still ship) |
| M-2 | 1.6 | 1.2 | `packages/mcp-fhir-server/package.json` | `license`, `repository` with `directory`, `publishConfig`, `keywords`, `engines` present | Fixed |
| M-3 | 1.6, 13.7 | 1.2, 13.1 | `packages/mcp-fhir-server/package.json` (`publishConfig.registry`) | `publishConfig` names npmjs; `npm config get registry` here still returns a mirror | Fixed + Maintainer action (item 4) |
| M-4 | 13.1 | 13.1 | `maintainer-checklist.md` | None possible in repo | Maintainer action (item 2) |
| M-5 | 1.8, 1.10 | 1.2 | `packages/mcp-fhir-server/README.md`, `packages/mcp-fhir-server/LICENSE` | Pack lists `README.md` and `LICENSE` | Fixed |
| M-6 | 1.3, 10.7, 10.14, 11.1, 11.2 | 1.1, 11.5, 11.7 | `S/version.ts`, `S/index.ts`, `S/http.ts`, `scripts/sync-manifest-version.mjs`, `CHANGELOG.md`, `release.yml` | `T/version.test.ts`; `CHANGELOG.md` has a dated `[1.0.0]` entry; release `verify` job compares tag, package and manifest | Fixed |
| M-7 | 11.3 | 11.8 | `docs/SECURITY.md` | Issues 1 to 3 read "Status: fixed" with commit reference; issue 4 "undecided" (D4) | Fixed |
| M-8 | 7.5, 7.6, 7.7, 1.2 | 9.1, 11.8 | `S/security/audit-logger.ts`, `S/index.ts`, `README.md`, `docs/SECURITY.md`, `server.json` | `T/audit-logger-integrity.test.ts` ("exits when AUDIT_HASH_KEY decodes to fewer than 32 bytes, without echoing it") | Fixed |
| M-9 | 14.11 | 11.9 | `packages/examples/http-bridge/package.json` (`express` `4.22.3` exact), root `package-lock.json` | Root `npm audit --omit=dev --audit-level=high` exit 0; bridge tests 16/16 | Fixed |
| M-10 | 2.6, 2.7 | 1.3 | `packages/mcp-fhir-server/package.json` (`cross-env`, `eventsource`, `node-fetch` pinned devDependencies), `S/test-http-integration.js` | No runtime `npm install` in the script; `test:http` not run (item 13) | Fixed |
| M-11 | 4.10, 4.11 | 4.10, 4.11 | `S/tools/fhir-tools.ts` | `T/search-reply-metadata.test.ts`; `T/search-reply-metadata.property.test.ts`; `T/response-path.test.ts` | Fixed |
| M-12 | 4.12 | 4.12, 4.13 | `S/security/phi-classifier.ts` | `T/phi-classifier-cache-bound.property.test.ts`; `T/phi-classifier-cache.test.ts` | Fixed |
| M-13 | 7.8, 7.9 | 9.1, 9.4 | `S/tools/error-reply.ts`, `S/tools/fhir-tools.ts`, `S/tools/terminology-tools.ts`, `S/security/audit-logger.ts`, `S/index.ts`, `S/http.ts` | `T/audit-logger-error-values.property.test.ts`; `T/audit-correlation.test.ts` ("error sites: class or HTTP status only") | Fixed |
| M-14 | 7.10, 7.11 | 9.1, 9.4 | `S/security/audit-logger.ts`, `S/index.ts`, `S/http.ts` | `T/audit-operation.property.test.ts` | Fixed |
| M-15 | 7.12, 7.13, 2.5, 13.5 | 9.7, 13.1 | `S/security/audit-logger.ts`, `docs/SECURITY.md`, `packages/mcp-fhir-server/scripts/lane-h-e2e.mjs`, `scripts/verify-publish-readiness.mjs` | `verify:publish` no-identifier scan PASS | Fixed + Maintainer action (history cleanup decision: item 5; history is not rewritten) |
| M-16 | 9.9, 9.10 | 6.3 | `S/tests/golden/*`, `S/tests/fixtures/masking-harness.ts`, `S/tests/golden-corpus.test.ts` | Golden cases run through the guard in safe mode; new cases `anonymous-caller-patient`, `none-level-carrier` | Fixed |
| M-17 | 5.18, 5.19 | 7.3, 11.8 | `S/http.ts`, `S/http-listener.ts`, `S/session-registry.ts`, `README.md`, `docs/SECURITY.md` | `T/session-registry.test.ts` (several principals from env); `T/http-loopback.test.ts` (two principals); README states no OAuth server exists | Fixed |
| M-18 | 6.1, 6.2, 6.3 | 3.3, 3.8, 7.9 | `S/security/rate-limiter.ts`, `S/security/security-middleware.ts`, `S/tools/security-gate.ts` | `T/rate-limiter-bounds.property.test.ts`; `T/security-gate.test.ts` ("denies without connectionId"); `T/rate-limiter.test.ts` | Fixed |
| M-19 | 3.15 | 3.7, 11.8 | `S/security/identity.ts`, docs | `T/identity-scopes.test.ts` ("each grant has exactly one accepted spelling") | Fixed |
| M-20 | 3.8 | 3.8 | `S/tools/security-gate.ts`, `S/tools/fhir-tools.ts`, `S/tools/terminology-tools.ts` | `T/security-gate.test.ts`; `T/response-path.test.ts` | Fixed |
| M-21 | 7.14, 7.15, 7.16, 7.17 | 9.1, 9.4, 11.8 | `S/security/audit-logger.ts`, `S/tools/security-gate.ts`, `docs/SECURITY.md` | `T/audit-logger-integrity.test.ts` (`seq`, `bootId`, HMAC chain); `T/audit-correlation.test.ts` ("write tools are refused when audit is disabled") | Fixed |
| M-22 | 6.4, 6.5, 6.6 | 7.9, 7.10 | `S/security/rate-limiter.ts` | `T/rate-limiter-scoring.property.test.ts` (injectable clock, 15 calls then 15 minutes) | Fixed |
| M-23 | 3.9, 3.10, 3.14 | 3.4, 3.6 | `S/security/input-validator.ts` | `T/input-validator.search-params.property.test.ts`; `T/input-validator.test.ts` | Fixed |
| M-24 | 3.12, 3.13 | 3.3, 3.4 | `S/security/input-validator.ts`, `S/tools/security-gate.ts` | `T/security-gate.test.ts`; `T/input-validator.test.ts` | Fixed |
| M-25 | 5.11 to 5.14 | 7.2 | `S/http-listener.ts`, `S/security-headers.ts` (moved from `S/security/` in 16.7), `README.md` | `T/security-headers.test.ts`; `T/http-listener-malformed-body.property.test.ts`; `T/http-listener.test.ts` | Fixed |
| M-26 | 3.10, 3.11 | 3.1 | `S/providers/url-safety.ts`, `S/providers/fhir-provider.ts` | `T/url-safety-path.property.test.ts`; `T/providers-stub-server.test.ts` | Fixed |
| M-27 | 12.1, 12.2 | 11.1, 11.2 | `S/providers/http-client.ts`, both providers | `T/upstream-client-limits.property.test.ts`; `T/providers-stub-server.test.ts` | Fixed |
| M-28 | 12.3 to 12.7, 11.7 | 11.3, 11.8 | `S/startup-config.ts`, `S/index.ts`, `S/http.ts`, `server.json`, docs | `T/startup-config.test.ts` ("validateStartup (upstream configuration)", one test per branch) | Fixed |
| M-29 | 12.8 to 12.11 | 4.7, 4.8, 4.9 | `S/tools/terminology-tools.ts`, `S/tools/fhir-tools.ts`, `S/providers/terminology-provider.ts` | `T/m29-edge-cases.test.ts`; `T/terminology-lookup-value.property.test.ts` | Fixed (D2) |
| M-30 | 5.15, 5.16, 5.17 | 7.3, 7.7 | `S/session-registry.ts`, `S/http.ts`, `S/http-listener.ts` | `T/session-registry.test.ts`; `T/session-admission-ownership.property.test.ts`; `T/http-loopback.test.ts` | Fixed |
| M-31 | 14.12 | 11.9 | `packages/examples/http-bridge/src/security/headers.ts`, `src/security/validation.ts` | Bridge tests: "errors carry no stack, no originalUrl and no internal message in production", "explicit development shows the message but still never a stack", "validation errors list field names only" | Fixed |
| M-32 | 14.13, 14.14 | 11.9 | `packages/examples/http-bridge/src/app.ts`, `src/security/headers.ts` | Bridge tests: "generic /tools/:toolName route is removed", "REQUIRE_HTTPS refuses plain HTTP and ignores a forged X-Forwarded-Proto" | Fixed |
| M-33 | 9.8 | 6.2 | `S/tests/response-path.test.ts` | Handler-level tests for `handleRead`, `handleSearch`, `handleCreate` against a stub Provider | Fixed |
| M-34 | 10.7, 10.8, 10.9 | 11.7 | `.github/workflows/release.yml` | Read-through: `verify` job (tag equals package and manifest version, ancestor of `origin/main`), `environment: mcp-registry-publish`, `concurrency: release`. Never run | Fixed + Maintainer action (items 3, 12) |
| M-35 | 10.10 to 10.13 | 11.6, 11.7 | `.github/workflows/ci.yml`, `.github/workflows/release.yml` | Read-through: `permissions: contents: read` default, `id-token: write` on publish only, tag via `env:` with regex, actions pinned to SHAs, `softprops/action-gh-release`, `upload-artifact@v4` | Fixed + Maintainer action (item 12) |
| M-36 | 10.15, 10.16, 10.17 | 11.6, 11.7 | `.github/workflows/ci.yml`, `.github/workflows/release.yml` | Read-through: audit and pack check in the PR dry-run job; `--provenance` on publish | Fixed + Maintainer action (secret scanning: item 9; D11 narrowed: audit and pack check now on the release path) |

### Low

| ID | Requirement | Task | Changed files | Closing evidence | Status |
|---|---|---|---|---|---|
| L-1 | 1.9 | 1.2 | `packages/mcp-fhir-server/package.json` | No `types` field, library use not intended | Accepted deviation (D10) |
| L-2 | 11.5 | 11.8 | `docs/AI_INTEGRATION.md`, `docs/QUICKSTART.md`, `packages/examples/claude-client/README.md`, `packages/examples/copilot-integration/README.md` | `git grep` for the old anchor returns nothing | Fixed |
| L-3 | 11.6 | 11.8 | `README.md`, `docs/AI_INTEGRATION.md`, `docs/SECURITY.md` | Docs name `phi_strict` and the other buckets (checked by search; not every bucket name was individually confirmed) | Fixed |
| L-4 | 8.6 | 7.12 | none (deferred) | `npm audit` shows 6 high, dev-only | Open (deferred, D9; no follow-up issue number yet) |
| L-5 | 13.3, 13.4 | 13.1 | `.gitignore` (entry present), `scripts/verify-publish-readiness.mjs` | `.claude/settings.local.json` is still tracked; `verify:publish` FAIL on this check | Maintainer action (item 7) |
| L-6 | 2.8 | 11.6 | `.github/workflows/ci.yml`, `packages/mcp-fhir-server/package.json` | Root `package.json` `engines.node` and Server `engines` are both `>=20`; the CI matrix is 20 and 22 | Fixed (Maintainer should confirm dropping Node 18 for the root) |
| L-7 | 4.13 | 4.3 | `S/security/narrative-scrubber.ts` deleted, `S/types/phi-types.ts` | File absent from tree and tarball; typecheck passes | Fixed |
| L-8 | 4.14, 4.15 | 4.4, 11.8 | `S/security/phi-masking-engine.ts`, docs | Safe Harbor pass for `deceased*` and `multipleBirth*` exists, off by default; docs say "pseudonymised" | Fixed |
| L-9 | 4.16, 9.2 | 4.1, 6.1 | `S/security/phi-classifier.ts`, `test-baseline.json` | Classifier test records `Organization` behaviour | Fixed + Maintainer action (policy unratified, D4, item 10) |
| L-10 | 4.17 | 4.3 | `S/security/phi-guard.ts` | `maskResource` method removed (only a comment mentions it) | Fixed |
| L-11 | 7.18, 7.19 | 9.6 | `S/security/rate-limiter.ts`, `S/security/security-middleware.ts` | `T/console-guard.test.ts` ("console.* structural guard") | Fixed (D6) |
| L-12 | 7.20 | 9.1 | `S/security/audit-logger.ts`, `S/tools/terminology-tools.ts` | `hasFilter` and `filterLength` asserted in tests under `S/tests` | Fixed |
| L-13 | 9.10, 11.4 | 6.3, 11.8 | `docs/SECURITY.md`, `S/tests/golden-corpus.test.ts`, harness comments | Read-through of docs and comments | Fixed |
| L-14 | 3.16, 6.9 | 3.7, 7.9 | `S/security/phi-guard.ts`, `S/security/phi-authorization-engine.ts`, `S/types/phi-types.ts`, `S/security/rate-limiter.ts` | Engine built with `allowEmergencyAccess: false` (type is a literal `false`); `emergencyBypass` removed; task 16.8 removed `isEmergencyAccess` and the `emergency` bucket (`T/rate-limiter.test.ts`, "has no emergency bucket") | Fixed (D7 closed) |
| L-15 | 6.1, 6.3, 6.7, 6.8, 6.9 | 7.9 | `S/security/rate-limiter.ts`, `S/security/security-middleware.ts` | `T/rate-limiter-bounds.property.test.ts`; `T/rate-limiter.test.ts` | Fixed |
| L-16 | 7.21, 7.22 | 9.6 | `S/security/security-middleware.ts` | `T/console-guard.test.ts` ("SecurityMiddleware flagged-but-allowed audit") | Fixed (D7 closed: `isEmergencyAccess` removed in task 16.8) |
| L-17 | 4.18 | 4.3 | `S/security/phi-authorization-engine.ts` | `T/phi-nested-rule-fallback.test.ts` | Fixed |
| L-18 | 12.3 to 12.7 | 11.3 | `S/startup-config.ts` | `T/startup-config.test.ts` | Fixed |
| L-19 | 3.7 | 3.3, 3.8 | `S/tools/security-gate.ts`, `S/tools/schemas.ts` | `T/security-gate.test.ts` (invalid or missing arguments give the fixed message) | Fixed |
| L-20 | 14.15 | 11.9 | `packages/examples/http-bridge/src/mcp-bridge.ts` | Bridge tests: "bearer token and X-API-Key are both accepted and the Server argument shape is forwarded", "bridge initializes once per child, fails pending requests on exit and restarts with back-off" | Fixed |
| L-21 | 14.16 | 11.9 | `packages/examples/http-bridge/package.json` | `"private": true`; the bridge is the only example with a `package.json` | Fixed |
| L-22 | 9.11 | 6.1 | `S/security/phi-authorization-engine.ts`, `jest.config.js` | Engine owns no timer and has `dispose()`; `forceExit` is absent from the jest config; the suite exits cleanly | Fixed |
| L-23 | 9.12 | 6.4 | `.eslintrc.js`, `S/tools/*`, `S/security/*` | `no-explicit-any` is an error for `src/tools` and `src/security` (non-test); lint 0 errors. 133 warnings remain elsewhere | Fixed |
| L-24 | 10.18 | 11.6 | `.github/workflows/ci.yml`, `.github/workflows/smoke.yml` | Smoke script moved to a scheduled and manual workflow | Fixed |
| L-25 | 10.19 | 11.6 | `.github/workflows/ci.yml` | `release/**` in push and pull-request branch lists | Fixed |
| L-26 | 10.20 | 11.7 | `.github/workflows/release.yml` | Release notes name the npm package and manifest name; the artifact is the `npm pack` tarball. Never run | Fixed |

## Counts

83 rows (6 Blocker, 15 High, 36 Medium, 26 Low), each ID once.

| Status | Count | Findings |
|---|---|---|
| Fixed | 68 | all rows not listed below (some carry a deviation note, D1 to D11) |
| Fixed + Maintainer action | 10 | B-1, B-2, B-6, H-14, M-3, M-15, M-34, M-35, M-36, L-9 |
| Accepted deviation | 2 | H-5, L-1 |
| Maintainer action | 2 | M-4, L-5 |
| Open | 1 | L-4 (deferred, D9) |

No Blocker is open. "Fixed" means the change and its evidence are in the working tree, not that anything is committed or has run in CI.

## Task 15.1: all-R4 resource coverage (user-requested extension)

- Single source of truth: `packages/mcp-fhir-server/src/types/r4-resources.ts` (146 concrete R4 types; the official 4.0.1 code system has 148 codes, minus abstract `Resource` and `DomainResource`; the task text said 145).
- `InputValidator` read allow-list, `RESOURCE_PHI_MATRIX`, the gate write check and `SecurityHeaders.isPHIEndpoint` all derive from it. Writes stay at the original 20 types; narrowing them is recommended in docs/SECURITY.md and not applied.
- Level change: `Media` RESTRICTED -> IDENTIFIABLE. No other previously classified type changed.
- `DocumentReference` is reachable; e2e L9 inverted. Masking fixes that make that safe: structural removal of any string `data` and of nested Narratives, global removal of `issue.diagnostics` and `header` / `channel.header`.
- Tests: `src/tests/r4-resources.test.ts`. Live per-type sweep is task 15.2.

## Task 16.5: typed denial reasons (design finding F10)

| Item | Requirement | Code | Tests | Status |
|---|---|---|---|---|
| One exhaustive `DenialReason` union and one reason-to-text table | F10 | `S/security/denial-reasons.ts` | `T/denial-reasons.test.ts` (compile-time `never` check, table equals switch) | Fixed |
| `Rate limit exceeded, retry later` only for admitted callers; unauthenticated or unauthorized callers keep `Access denied` | F10 | `S/tools/security-gate.ts` (`admitted`), `clientMessageFor` | `T/denial-reasons.test.ts` ("ordering" and "no echo" groups) | Fixed |
| Limiter and middleware return typed codes (`rate_limited`, `suspicious_activity`, `ip_blocked`) | F10 | `S/security/rate-limiter.ts`, `S/security/security-middleware.ts` | `T/rate-limiter.test.ts`, `T/rate-limiter-scoring.property.test.ts`, `T/security-integration.test.ts` | Fixed |
| PHI-guard denial uses `phi_denied` and the fixed text, never the engine's reason | F10 | `S/tools/reply-shaping.ts`, `S/tools/pipeline.ts` | `T/pipeline.test.ts` ("fixed phi_denied text"), `T/denial-reasons.test.ts` | Fixed |
| Audit record carries the reason code | F10 | `S/tools/security-gate.ts`, `S/tools/pipeline.ts` | `T/denial-reasons.test.ts` ("audit record" group) | Fixed |
| `permission_mismatch` removed from types, docs and design | 16.4 follow-up | `S/security/denial-reasons.ts`; design.md | `T/denial-reasons.test.ts` | Fixed |
| Live check: 11th rapid read on one connection | F10 | n/a | `scripts/lane-h-e2e.mjs` section L10 | Passed against HAPI |
