# Implementation Plan: MCP Registry Publish Review

## Overview

This plan runs the pre-publication review as a sequence of read-only review passes. Each pass inspects files and runs allow-listed evidence commands from design.md. Each pass appends its Findings to one working file, `.kiro/specs/mcp-registry-publish-review/review-report.md`. The last pass sorts, summarizes, and self-checks that file so it becomes the single Review_Report.

No source, configuration, or documentation file is changed. The only file written is `review-report.md`. Evidence excerpts must not contain secret values or PHI-shaped data. Commands that cannot run are recorded under "Commands Run / Skipped" with the reason, and no result is invented.

Every Finding uses the record shape from design.md: id, severity, area, title, location, description, evidence, suggested fix, and confidence (Verified, Inferred or Unverified).

## Tasks

- [x] 1. Prepare the review
  - [x] 1.1 Create the report skeleton and record the baseline
    - Run `git status --porcelain` and note the clean or dirty baseline. Later checks compare against it.
    - Create `review-report.md` with the headings from design.md "Report Structure": Scope and Method, Publish-Readiness Verdict, Summary, Findings, Commands Run / Skipped, Sources Consulted.
    - Add a "Working Ledger" section where each pass appends its draft Findings. It is merged into Findings at assembly.
    - _Requirements: 8.1, 8.7, 8.8_

- [x] 2. Registry documentation lookup (pass 0)
  - [x] 2.1 Fetch the current MCP Registry publishing requirements
    - Use `web_fetch` or `remote_web_search` on the official MCP Registry publishing docs at https://modelcontextprotocol.io/.
    - Record the required `server.json` fields, the `mcpName` format, and the ownership or verification steps. Record the doc URLs and fetch date under Sources Consulted.
    - Treat the live docs as authoritative where they conflict with the "known workspace findings" in requirements.md.
    - _Requirements: 1.1_

- [x] 3. Review pass: Registry publish readiness
  - [x] 3.1 Assess manifest, package metadata and tarball contents
    - Check for `server.json` and `mcpName`. Record a Blocker for each one that is absent, naming the required fields or format from 2.1.
    - Check repository URL placeholders in all `package.json` files.
    - Check `license`, `repository`, `publishConfig`, `keywords`, `engines`, `files`, `bin` and `main` in `packages/mcp-fhir-server/package.json`.
    - Assess whether the private root package affects publishing the workspace member.
    - Run `npm pack --dry-run -w @fhir-mcp/server` and `npm publish --dry-run -w @fhir-mcp/server`. Check for unintended files such as src, tests, or dev config.
    - Append Findings to the Working Ledger. Cite the doc URL as Evidence.
    - _Requirements: 1.2, 1.3, 1.4, 1.5, 1.6, 1.7_

- [x] 4. Review pass: Documentation and licensing
  - [x] 4.1 Compare docs to source and check licensing files
    - Check for `README.md` and `LICENSE` in `packages/mcp-fhir-server`.
    - Compare tools, configuration options and env vars in `docs/*.md` against `src/index.ts`, `src/http.ts` and `grep` results for `process.env.`.
    - For each mismatch, cite Evidence from both the document and the source.
    - Check that `CHANGELOG.md` matches the Server_Package `version`.
    - Append Findings to the Working Ledger.
    - _Requirements: 2.1, 2.2, 2.3, 2.4_

- [x] 5. Review pass: Dependencies and build scripts
  - [x] 5.1 Assess SDK version, audit results, scripts and build output
    - Assess `@modelcontextprotocol/sdk@^0.5.0` against current protocol and registry requirements.
    - Run `npm audit --omit=dev` and `npm audit`. Record each high or critical advisory as a Finding. Do not run `npm audit fix`.
    - Flag scripts that use `VAR=value cmd` syntax, such as `start:http` and `test:http`. Name each script and suggest a cross-platform alternative.
    - Identify stray or unreferenced root files such as `audit-logger-test.js` and `manual-qa-test.js`. Check them against all `package.json` scripts and CI steps.
    - Run `npm run build -w @fhir-mcp/server`. Check that the entry points referenced by `main` and `bin` exist in `dist`.
    - Append Findings to the Working Ledger.
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5_

- [x] 6. Review pass: PHI protection
  - [x] 6.1 Trace response paths and review masking modules
    - Review `phi-classifier.ts`, `phi-masking-engine.ts`, `phi-guard.ts` and `narrative-scrubber.ts`.
    - Check handling of resource types, contained resources, bundles, attachments and free-text narrative fields.
    - Search `providers/`, `index.ts` and `http.ts` for response paths. Record a Blocker with the code path as Evidence for any path that returns FHIR data without passing through the masking engine.
    - Append Findings to the Working Ledger.
    - _Requirements: 4.1, 4.2, 4.3_

  - [x] 6.2 Assess PHI in errors and logs, and fixture coverage
    - Check whether error messages, logs and audit entries can embed PHI values.
    - Check whether `src/tests/golden/*` and `fixtures/canary.ts` cover the masking behaviors reviewed in 6.1. Verify they exercise real masking paths and not only output shape.
    - Append Findings to the Working Ledger.
    - _Requirements: 4.4, 4.5_

- [x] 7. Review pass: Authorization, identity and audit
  - [x] 7.1 Review authorization and identity
    - Review `phi-authorization-engine.ts` and `identity.ts` for bypass, default-allow behavior and identity spoofing through client-supplied values.
    - Append Findings to the Working Ledger.
    - _Requirements: 5.1_

  - [x] 7.2 Review audit logging and the remaining security modules
    - Review `audit-logger.ts` for event completeness, tamper resistance and absence of PHI values.
    - Review `rate-limiter.ts`, `security-middleware.ts`, `security-headers.ts` and `input-validator.ts` for bypass conditions and unbounded resource use.
    - Search `catch` blocks under `src/security` for fail-open behavior. Record each one as High or Blocker with Evidence.
    - Assess the default configuration of each module when no explicit configuration is given.
    - Append Findings to the Working Ledger.
    - _Requirements: 5.2, 5.3, 5.4, 5.5_

- [x] 8. Review pass: Providers and transport
  - [x] 8.1 Review providers and the tool layer
    - Review `fhir-provider.ts` and `terminology-provider.ts` for SSRF, unvalidated URLs, missing timeouts, TLS verification and credential handling.
    - Review `index.ts` for tool schema correctness, input validation, and error responses that leak stack traces or internal paths.
    - Append Findings to the Working Ledger.
    - _Requirements: 6.1, 6.3_

  - [x] 8.2 Review HTTP transport, HTTP bridge and secret scan
    - Review `http.ts` for authentication, CORS, request size limits, session handling and the default bind address.
    - Review `packages/examples/http-bridge` against the same categories. Record whether `npm pack --dry-run` shows it excluded from the published package.
    - Run the secret scan from design.md. Record each hit as a Blocker by location only, never reproducing the value.
    - Append Findings to the Working Ledger.
    - _Requirements: 6.2, 6.4, 6.5_

- [x] 9. Review pass: Tests and CI
  - [x] 9.1 Run build and tests and assess security coverage
    - Run `npm run build -w @fhir-mcp/server` and `npm test -w @fhir-mcp/server`. Also run `test:coverage`, `lint` and `typecheck` if the scripts exist. Record pass and fail counts as Evidence.
    - Map the Security_Modules to test files under `src/tests/`. Record untested security-relevant paths as Findings.
    - For any command that cannot run, record the exact command and the reason under Commands Run / Skipped.
    - Append Findings to the Working Ledger.
    - _Requirements: 7.1, 7.2, 7.5_

  - [x] 9.2 Review CI and release workflows
    - Review `.github/workflows/ci.yml` for build, test, lint, audit and provenance steps.
    - Review `.github/workflows/release.yml` for the npm publish step, how the token secret is referenced (name only), trigger conditions, and whether the Server_Manifest is validated or published.
    - Append Findings to the Working Ledger.
    - _Requirements: 7.3, 7.4_

- [x] 10. Checkpoint - Confirm all passes are complete
  - Confirm every checklist item in all 7 areas became a Finding or is listed as a passing check in Scope and Method. Ask the user if questions arise.

- [x] 11. Assemble and verify the Review_Report
  - [x] 11.1 Merge, classify and render the report
    - De-duplicate overlapping Findings. Apply the Severity Rubric from design.md, assigning the higher severity and Inferred confidence when ambiguous.
    - Assign sequential severity-prefixed IDs (B-, H-, M-, L-).
    - Move Findings from the Working Ledger into the Findings section, ordered Blocker, High, Medium, Low.
    - Fill the Summary table (Severity × Area counts) and the Publish-Readiness Verdict listing every Blocker. Remove the Working Ledger section.
    - Complete Commands Run / Skipped and Sources Consulted.
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.8_

  - [x] 11.2 Run the self-checks and confirm no repository changes
    - Check that every Finding has an ID, Severity, location, description, at least one Evidence entry, suggested fix and confidence. A Verified Finding needs Evidence that is not only a doc reference.
    - Check that the Summary counts match the Findings list, and that the Verdict lists exactly the Blocker IDs.
    - Scan Evidence excerpts for 9-digit numbers, phone-shaped strings and credential-shaped values. Remove any hit.
    - Check that no skipped command is cited as if it ran.
    - Run `git status --porcelain` and compare it to the 1.1 baseline. Only `review-report.md` may differ.
    - _Requirements: 4.4, 6.5, 7.5, 8.2, 8.4, 8.5, 8.6, 8.7_

- [x] 12. Final checkpoint - Report ready for user review
  - Ensure `review-report.md` is complete and consistent, and ask the user if questions arise.

## Notes

- This plan has no code changes and no automated tests. The design has no executable test suite, so no `*` optional sub-tasks are used. Design Properties 1 to 8 are checked in task 11.2.
- Passes append to one shared file, so the dependency graph runs them one wave at a time. The file is `review-report.md`.
- Network-dependent commands (`npm audit`, `npm publish --dry-run`, web lookups) may fail. If they do, record them as skipped with the reason.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["2.1"] },
    { "id": 2, "tasks": ["3.1"] },
    { "id": 3, "tasks": ["4.1"] },
    { "id": 4, "tasks": ["5.1"] },
    { "id": 5, "tasks": ["6.1"] },
    { "id": 6, "tasks": ["6.2"] },
    { "id": 7, "tasks": ["7.1"] },
    { "id": 8, "tasks": ["7.2"] },
    { "id": 9, "tasks": ["8.1"] },
    { "id": 10, "tasks": ["8.2"] },
    { "id": 11, "tasks": ["9.1"] },
    { "id": 12, "tasks": ["9.2"] },
    { "id": 13, "tasks": ["11.1"] },
    { "id": 14, "tasks": ["11.2"] }
  ]
}
```
