# Design Document

## Overview

This design describes how the pre-publication review of the FHIR MCP server repository is conducted and reported. The review is read-only: it produces a single markdown Review_Report under `.kiro/specs/mcp-registry-publish-review/`, and does not modify any source, configuration, or documentation file in the repository.

The review covers two broad areas defined in requirements.md:

1. **Publish readiness** — whether `@fhir-mcp/server` (at `packages/mcp-fhir-server`) can be published to the MCP Registry as-is: manifest, package metadata, docs, licensing, dependencies, build scripts, CI/release pipeline.
2. **Deep security/code review** — PHI handling, authorization/identity, audit, rate limiting, security middleware, providers, HTTP transport, and tests under `packages/mcp-fhir-server/src`, plus the in-scope `packages/examples/http-bridge`.

The Reviewer (the agent executing this spec) works area by area, gathers Evidence using read-only commands and file inspection, classifies each issue into a Finding with a Severity, and assembles everything into the Review_Report at the end.

## Architecture

The review is organized as a pipeline of independent **review passes**, each scoped to one requirement area, feeding a shared **Findings Ledger** that is rendered into the final report.

```
                         ┌─────────────────────────┐
                         │ 0. Registry Doc Lookup   │
                         │ (web_fetch MCP registry   │
                         │  publishing requirements) │
                         └────────────┬─────────────┘
                                      │
      ┌───────────────┬──────────────┼──────────────┬───────────────┬────────────────┐
      ▼               ▼               ▼              ▼               ▼                ▼
┌───────────┐  ┌─────────────┐ ┌─────────────┐ ┌───────────┐ ┌───────────────┐ ┌─────────────┐
│1. Publish │  │2. Docs &    │ │3. Deps &    │ │4. PHI     │ │5. AuthZ/      │ │6. Providers/ │
│  Readiness│  │  Licensing  │ │  Build      │ │ Protection │ │ Identity/Audit│ │  Transport   │
└─────┬─────┘  └──────┬──────┘ └──────┬──────┘ └─────┬─────┘ └──────┬────────┘ └──────┬───────┘
      │               │               │              │              │                 │
      └───────────────┴───────────────┴──────┬───────┴──────────────┴─────────────────┘
                                              ▼
                                   ┌────────────────────┐
                                   │ 7. Tests & CI pass  │
                                   └──────────┬──────────┘
                                              ▼
                                   ┌────────────────────┐
                                   │  Findings Ledger    │
                                   │ (in-memory list of  │
                                   │  Finding records)   │
                                   └──────────┬──────────┘
                                              ▼
                                   ┌────────────────────┐
                                   │ 8. Report Assembly  │
                                   │  (sort, summarize,  │
                                   │   render markdown)  │
                                   └──────────┬──────────┘
                                              ▼
                              .kiro/specs/.../review-report.md
```

Each review pass is independent and can be executed in any order, but pass 0 (registry documentation lookup) must complete before pass 1 produces its Findings, since Requirement 1.1 requires verifying current MCP Registry requirements before recording Findings about the manifest.

### Why this structure

- **Read-only by construction**: every pass only uses inspection commands (`cat`/read_file, `npm pack --dry-run`, `npm audit`, `npm run build`, `npm test`, grep/search). No pass edits a file. This directly satisfies Requirement 8.7.
- **One ledger, one report**: all passes append to the same Findings Ledger structure so the final report (Requirement 8) can sort and summarize uniformly regardless of which pass produced a Finding.
- **Area traceability**: each Finding records which requirement area it came from, so the summary table (Requirement 8.4, "by area") is a simple grouping of the ledger.

## Components and Interfaces

### Finding record

Every Finding, regardless of which pass produced it, is captured with the same shape before being rendered into the report:

```
Finding {
  id: string            // e.g. "B-1", "H-3", "M-2", "L-1" (severity-prefixed, sequential)
  severity: "Blocker" | "High" | "Medium" | "Low"
  area: "Publish Readiness" | "Docs & Licensing" | "Dependencies & Build"
        | "PHI Protection" | "AuthZ/Identity/Audit" | "Providers & Transport"
        | "Tests & CI"
  title: string          // one-line summary
  location: string       // file path + line range, or command name
  description: string    // what is wrong and why it matters
  evidence: Evidence[]   // supporting file excerpts / command output / test result
  suggestedFix: string   // concrete remediation
  confidence: "Verified" | "Inferred" | "Unverified"
}

Evidence {
  kind: "file" | "command_output" | "test_result" | "doc_reference"
  ref: string            // file path with line range, or command invoked
  excerpt: string        // short supporting excerpt (no secret values, no PHI)
}
```

The `confidence` field is how the design satisfies Requirement 8.6 ("distinguish verified facts, inferences, and unverified items"):
- **Verified**: directly observed in a file or command output cited as Evidence.
- **Inferred**: a reasonable conclusion drawn from verified facts but not directly observed (e.g., "this likely fails on Windows CI runners" inferred from script syntax, without actually running it on Windows CI).
- **Unverified**: a command could not be run or a fact could not be confirmed in the review environment (ties to Requirement 7.5).

### Review pass interface

Each pass is a self-contained procedure with the same shape:

```
ReviewPass {
  area: string
  inputs: FilePath[]              // files/directories this pass reads
  evidenceCommands: Command[]     // read-only commands this pass may run
  run(): Finding[]
}
```

No pass has write access to `inputs`. `evidenceCommands` are restricted to the allow-list in "Evidence Gathering Commands" below.

### Report assembly

The final step reads the full Findings Ledger and renders:
1. Title, scope statement, and review date.
2. Summary table: counts by Severity × Area (Requirement 8.4).
3. Publish-readiness verdict: pass/fail plus the list of every Blocker (Requirement 8.5).
4. Findings sorted Blocker → High → Medium → Low, each in the Finding record shape (Requirement 8.2, 8.3).
5. Appendix: commands run, commands skipped (with reason), and MCP Registry documentation sources consulted.

## Data Models

The review has no persisted runtime data model since it produces a single static document. The only "data model" is the Finding/Evidence structure above, which exists only for the duration of the review and is serialized directly into `review-report.md`. No database, no intermediate files, no state outside the report itself — this keeps the review provably read-only and side-effect-free aside from the one output file permitted by Requirement 8.8.

## Review Method

1. **Registry requirements lookup** (Requirement 1.1): fetch current MCP Registry publishing docs from `https://modelcontextprotocol.io/` (registry/publish-server pages) via `web_fetch` or `remote_web_search`. Record the exact fields `server.json` must contain, the `mcpName` naming convention, and any ownership/verification steps. Cite the doc URL as Evidence for every Finding in Requirement 1.
2. **Area passes** (Requirements 1–7): for each area, open the relevant files, run the Evidence Gathering Commands in that area's checklist, and record a Finding for each checklist item that fails, plus confirm (without creating a Finding) the items that pass, so the report can state what was checked.
3. **Report assembly** (Requirement 8): merge all Findings into the ledger, de-duplicate overlapping issues (e.g., the same missing field flagged by both a manual read and `npm pack --dry-run`), assign sequential IDs per severity, and render the report.

## Checklists per Area

### 1. Registry Publish Readiness
- [ ] `server.json` exists at the expected location and contains the fields required by current MCP Registry docs (name, description, version, packages/remotes, repository).
- [ ] `packages/mcp-fhir-server/package.json` has `mcpName` in the registry-required format (typically `io.github.<owner>/<name>` or domain-verified equivalent).
- [ ] Repository URL fields across `package.json` files are real, non-placeholder URLs.
- [ ] `license`, `repository`, `publishConfig`, `keywords`, `engines` are present and correct on `@fhir-mcp/server`'s `package.json`.
- [ ] `files`, `bin`, `main` correctly describe the publishable surface; `bin` entry file exists after build.
- [ ] Root package `private: true` does not block publishing the workspace member (`npm publish -w @fhir-mcp/server` path checked).
- [ ] `npm pack --dry-run` tarball contents are exactly what's intended (no src, tests, secrets, or dev config leaking in).

### 2. Documentation and Licensing
- [ ] `packages/mcp-fhir-server` has its own `README.md` and `LICENSE`.
- [ ] Tools, config options, and env vars documented in `docs/` match what `src/index.ts` and `src/http.ts` actually implement.
- [ ] `CHANGELOG.md` entries are consistent with the current `version` field.

### 3. Dependencies and Build Scripts
- [ ] `@modelcontextprotocol/sdk@^0.5.0` is compatible with the current protocol/registry version (checked against registry docs/changelog).
- [ ] `npm audit` run at workspace root; every High/Critical advisory recorded.
- [ ] Scripts using `VAR=value command` shell syntax (`start:http`, `test:http`) are flagged as non-portable to Windows (`cmd.exe`/PowerShell), with `cross-env` or equivalent suggested.
- [ ] Stray root scripts (`audit-logger-test.js`, `manual-qa-test.js`) are identified as unreferenced from any `package.json` script or CI step.
- [ ] After `npm run build`, `dist/index.js` and `dist/http.js` exist and match `main`/`bin`.

### 4. PHI Protection
- [ ] Every code path in `providers/`, `index.ts`, and `http.ts` that returns FHIR data passes through `phi-masking-engine.ts` before reaching the client.
- [ ] `phi-classifier.ts` classification covers all FHIR resource types exercised by the providers, including resources referenced via `contained`, `Bundle.entry`, and `DocumentReference`/attachment binary content.
- [ ] `narrative-scrubber.ts` is applied to free-text/narrative fields (e.g. `Narrative.div`, `Observation.note`) before output.
- [ ] `audit-logger.ts` output and thrown error messages/logs do not embed raw PHI values (names, IDs, dates of birth, contact info).
- [ ] Golden tests (`src/tests/golden/*`) and canary fixtures (`fixtures/canary.ts`) cover: mixed bundles, restricted coverage, document attachments, contained-resource patients — confirm these map to real masking code paths, not just shape checks.

### 5. Authorization, Identity and Audit
- [ ] `phi-authorization-engine.ts` has no default-allow branch; every decision path is explicit allow/deny.
- [ ] `identity.ts` cannot be spoofed via client-supplied headers/claims without verification.
- [ ] `audit-logger.ts` records enough fields to reconstruct who/what/when for each PHI access, and entries can't be edited after write (or the design explicitly accepts this).
- [ ] `rate-limiter.ts`, `security-middleware.ts`, `security-headers.ts`, `input-validator.ts`: identify any internal-error path that fails open (allows the request through) rather than failing closed.
- [ ] Default configuration (server started with no env vars / config file) for each Security_Modules component is safe (deny-by-default, rate limits on, headers set).

### 6. Providers and Transport
- [ ] `fhir-provider.ts` / `terminology-provider.ts`: outbound URLs validated/allow-listed (SSRF), timeouts set, TLS verification not disabled, credentials not logged or hardcoded.
- [ ] `http.ts`: authentication required, CORS policy explicit (not wildcard with credentials), request body size limited, session handling safe, default bind address (`0.0.0.0` vs `127.0.0.1`) assessed for the deployment model.
- [ ] `index.ts`: each MCP tool schema validates its inputs (zod/joi) before use; errors don't leak stack traces or internal paths to the client.
- [ ] `packages/examples/http-bridge`: same authN/CORS/size-limit/timeout checks as `http.ts`; confirm it is excluded from the `@fhir-mcp/server` publish tarball (it's a separate workspace package, confirm via `files`/`npm pack --dry-run`).
- [ ] Repository-wide secret scan (grep for API keys, tokens, connection strings) — any hit is cited by location only, value never reproduced in the report.

### 7. Tests and CI
- [ ] `npm run build` and `npm test` (via `scripts/run-jest.mjs`) run clean; capture pass/fail counts as Evidence.
- [ ] Test coverage of Security_Modules specifically: check `src/tests/` for files exercising `phi-authorization-engine`, `audit-logger`, `rate-limiter`, `input-validator`; note any with no corresponding test file.
- [ ] `.github/workflows/ci.yml`: build, test, lint, `npm audit`, and any provenance/SLSA step present.
- [ ] `.github/workflows/release.yml`: npm publish step, how the npm token secret is referenced (not its value), trigger conditions (tag/manual/release), and whether `server.json` is published/validated as part of release.
- [ ] Any command that cannot be run in this environment (e.g., no network, no npm registry access) is listed with the exact command and the reason it was skipped.

## Evidence Gathering Commands

All commands are read-only and run from the repository root unless noted. Output is captured as Evidence excerpts (trimmed, no secret values).

```powershell
# Area 1 — Publish readiness
Test-Path .\server.json
npm pack --dry-run -w @fhir-mcp/server
npm publish --dry-run -w @fhir-mcp/server

# Area 3 — Dependencies and build
npm audit --omit=dev
npm audit
npm run build -w @fhir-mcp/server
Get-ChildItem .\packages\mcp-fhir-server\dist

# Area 4/5/6 — source inspection (read-only greps, no execution)
# (use grep_search tool in-agent rather than shell grep; listed here for completeness)
rg -n "res\.json\(|response\.write\(|send\(" packages/mcp-fhir-server/src
rg -n "process\.env\." packages/mcp-fhir-server/src
rg -n "catch" packages/mcp-fhir-server/src/security

# Area 7 — tests and CI
npm test -w @fhir-mcp/server
npm run test:coverage -w @fhir-mcp/server
npm run lint -w @fhir-mcp/server
npm run typecheck -w @fhir-mcp/server

# Secret scan (area 6)
rg -n "(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][A-Za-z0-9]" --iglob "!*.lock" .
```

Commands that require network access to the npm registry (`npm publish --dry-run`, `npm audit` against the live advisory DB) or that would need a Windows CI runner to confirm script portability are run if the environment allows; if they fail or are unavailable, the Reviewer records them under Requirement 7.5 as "stated but not run" with the reason, rather than guessing the result.

## Severity Rubric

| Severity | Definition | Examples from this review |
|---|---|---|
| **Blocker** | Prevents MCP Registry publication outright, or allows PHI to leak/be exposed. Must be fixed before publishing. | Missing `server.json`; missing `mcpName`; a response path that bypasses `phi-masking-engine.ts`; a committed secret; authorization default-allow. |
| **High** | Not an outright publish blocker or confirmed PHI leak, but a serious security, correctness, or reliability defect likely to cause harm or failure in production or for registry users. | Security module fails open on internal error; SSRF-exploitable provider URL; no test coverage for an authorization path; placeholder repository URL. |
| **Medium** | A real defect or gap that should be fixed before or shortly after publishing, but has limited blast radius or a workaround exists. | Missing per-package README/LICENSE; Windows-incompatible npm script; outdated SDK version with no known vulnerability; CI missing an audit step. |
| **Low** | A quality, consistency, or polish issue with no functional or security impact. | Stray root test scripts; CHANGELOG drift; missing `keywords`/`engines` fields with no functional effect. |

Classification procedure for each candidate issue:
1. Does it block publication per current MCP Registry requirements, or can it expose PHI to an unintended party? → **Blocker**.
2. Does it create a meaningful security exposure (bypassable control, fail-open, SSRF, credential handling) or a correctness defect with real production impact? → **High**.
3. Is it a real gap but bounded, cosmetic-adjacent, or easily mitigated (missing metadata, cross-platform script quirk, doc drift)? → **Medium**.
4. Is it purely cosmetic/housekeeping with no behavioral impact? → **Low**.

Any Finding that is ambiguous between two levels is assigned the higher severity, and the `confidence` field is set to "Inferred" rather than "Verified" to signal the judgment call.

## Error Handling

Since the review performs no mutating actions, "error handling" here concerns how the Reviewer handles failures while gathering Evidence, not runtime error handling in the application (that's itself a review target under Requirement 5 and 6):

- **Command fails or is unavailable** (no network, missing binary, permission denied): record the exact command and failure reason in the report's appendix per Requirement 7.5; do not fabricate a result; do not retry destructively (e.g., no `npm audit fix`).
- **File referenced in requirements.md no longer exists or has moved**: note this explicitly as a Finding under the relevant area rather than silently skipping the checklist item.
- **Ambiguous or conflicting documentation** (e.g., MCP Registry docs changed since requirements.md was written): cite the fetched documentation with its URL and timestamp, and prefer the live documentation over the "known workspace findings" stated in requirements.md where they conflict.
- **Potential PHI/secret in evidence**: when citing Evidence, excerpt only the minimum needed to support the Finding, and never reproduce secret values or PHI-shaped data verbatim — reference by field name/location instead (consistent with Requirement 6.5's "without reproducing the secret value").

## Report Structure

The Review_Report (`review-report.md`) is written to `.kiro/specs/mcp-registry-publish-review/` and follows this structure:

```markdown
# MCP Registry Publish Review Report

## Scope and Method
(what was reviewed, review date, commands run, registry docs consulted with links)

## Publish-Readiness Verdict
PASS | FAIL — [N] Blocker finding(s) must be resolved before publishing.
- B-1: <title>
- B-2: <title>
...

## Summary

| Severity | Publish Readiness | Docs & Licensing | Deps & Build | PHI Protection | AuthZ/Identity/Audit | Providers & Transport | Tests & CI | Total |
|---|---|---|---|---|---|---|---|---|
| Blocker | | | | | | | | |
| High | | | | | | | | |
| Medium | | | | | | | | |
| Low | | | | | | | | |
| **Total** | | | | | | | | |

## Findings

### Blocker

#### B-1: <title>
- **Area**: ...
- **Location**: `path/to/file.ts:L10-L20`
- **Confidence**: Verified | Inferred | Unverified
- **Description**: ...
- **Evidence**: ...
- **Suggested Fix**: ...

(repeat for all Blocker, then High, then Medium, then Low)

## Commands Run / Skipped
| Command | Result | Notes |
|---|---|---|

## Sources Consulted
- MCP Registry publishing docs: <url>
- ...
```

This ordering satisfies Requirement 8.3 (Blocker → Low) and 8.5 (verdict lists every Blocker up front), while the Summary table satisfies 8.4 (counts by severity and area).

## Testing Strategy

This feature produces a report, not executable software, so there is no unit/property test suite for the review's "output." Correctness is instead validated by:

- **Self-check before finalizing the report**: confirm every Finding has a non-empty `location` and at least one `Evidence` entry (Requirement 8.2), and that no Evidence excerpt contains a 9+ digit number, email, phone number, or value resembling a secret/credential (Requirement 6.5, PHI constraints).
- **Area coverage check**: confirm every checklist item across all 7 areas was either turned into a Finding or explicitly confirmed as passing in the report's "Scope and Method" section — no silent gaps.
- **Severity audit**: re-read the Blocker list against the rubric once more before finalizing, since an inflated or deflated Blocker list directly changes the publish-readiness verdict.
- **No side effects check**: before writing `review-report.md`, confirm via `git status` (read-only) that no other file in the working tree was modified during the review.

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system-essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

This feature is a documentation/report-generation process rather than a pure-function codebase, so properties here constrain the structure and consistency of the Review_Report and the Reviewer's process, not a tested software module. They are intended to be checked by the self-check and area-coverage review steps described above rather than by an automated property-based test suite.

### Property 1: Every Finding is fully populated

For all Findings in the Review_Report, the Finding has a non-empty identifier, a Severity in {Blocker, High, Medium, Low}, a location, a description, at least one Evidence entry, and a suggested fix.

**Validates: Requirements 8.2**

### Property 2: Findings are sorted by descending severity

For any two Findings A and B in the Review_Report where A appears before B, the Severity rank of A is greater than or equal to the Severity rank of B, using the order Blocker > High > Medium > Low.

**Validates: Requirements 8.3**

### Property 3: Verdict lists exactly the Blocker findings

For all Findings in the Review_Report with Severity = Blocker, the Finding's identifier appears in the Publish-Readiness Verdict section, and for all identifiers listed in the Publish-Readiness Verdict section, the corresponding Finding has Severity = Blocker.

**Validates: Requirements 8.5**

### Property 4: Summary counts match the Findings list

For any Severity/Area cell in the Summary table, the recorded count equals the number of Findings in the Review_Report with that exact Severity and Area.

**Validates: Requirements 8.4**

### Property 5: Every Finding declares a confidence level

For all Findings in the Review_Report, the Finding's confidence field is one of {Verified, Inferred, Unverified}, and a Finding marked Verified has at least one Evidence entry of kind "file", "command_output", or "test_result" (not solely "doc_reference").

**Validates: Requirements 8.6**

### Property 6: No PHI or secret value is reproduced in Evidence

For all Evidence excerpts in the Review_Report, the excerpt does not contain a 9-digit numeric sequence, a phone-number-shaped string, or a credential-shaped string (matching patterns such as `key=`, `token=`, `password=` followed by a literal value).

**Validates: Requirements 4.4, 6.5**

### Property 7: Repository files are unchanged by the review

For any file in the repository other than the Review_Report itself, the file's content and modification state before the review started is identical to its state after the review completes.

**Validates: Requirements 8.7**

### Property 8: Skipped commands are disclosed, not fabricated

For any Evidence Gathering Command listed in the design that could not be executed in the review environment, the Review_Report's "Commands Run / Skipped" section contains that command together with a stated reason, and no Finding cites that command's output as if it had run.

**Validates: Requirements 7.5**
