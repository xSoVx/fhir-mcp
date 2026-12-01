# Implementation Plan: MCP Registry Publish Remediation

## Overview

This plan closes the 83 findings of the MCP Registry Publish Review for `@fhir-mcp/server` (`packages/mcp-fhir-server`). It follows the design's delivery phases A to F. Implementation language is TypeScript (Node.js, Jest, `fast-check` for property tests), as used in the design. Each task names the requirement clauses and finding IDs it closes.

Phase map:
- Phase A: registry manifest, metadata, build (Task 1)
- Phase B: authorization gate, validation, masking, quality gate (Tasks 3, 4, 6)
- Phase C: HTTP transport, SDK upgrade, rate limiter (Task 7)
- Phase D: audit integrity (Task 9)
- Phase E: providers, CI and release, docs, bridge, Compose (Task 11)
- Phase F: traceability and sign-off (Task 13)

All synthetic test values must use the existing Canary constant or obvious placeholders. No task may introduce a 9-digit identifier, phone-shaped string or credential-shaped value in source, tests, docs or comments.

## Agent and Skill Assignment

Rules:

- Persona files live in `.agents/skills/subagents/<name>.md`. Skills live in `.agents/skills/<skill>/SKILL.md`. Only `grilling` and `grill-me` exist, and `grill-me` just runs `grilling`.
- Before starting a task, the executing subagent MUST read every persona file and skill file listed on that task.
- For each file it MUST print one line in the form `LOADED: <relative path> | name: <frontmatter name or first heading>`.
- It MUST verify that each file was actually read by quoting its name. If any listed file is missing or unreadable, it MUST STOP and report instead of starting the task.
- The task MUST NOT be marked in progress until all LOADED lines are printed.
- Execution always runs through the `spec-task-execution` subagent, which adopts the listed persona's instructions after loading them.

| Task | Persona file | Skill file |
| --- | --- | --- |
| 1.1 | `.agents/skills/subagents/mcp-registry-navigator.md` | none |
| 1.2 | `.agents/skills/subagents/mcp-registry-navigator.md` | none |
| 1.3 | `.agents/skills/subagents/typescript-expert.md` | none |
| 2 | `.agents/skills/subagents/code-reviewer.md` | none |
| 3.1 | `.agents/skills/subagents/typescript-expert.md` | none |
| 3.2 | `.agents/skills/subagents/test-automator.md` | none |
| 3.3 | `.agents/skills/subagents/mcp-server-architect.md` | none |
| 3.4 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 3.5 | `.agents/skills/subagents/test-automator.md` | none |
| 3.6 | `.agents/skills/subagents/test-automator.md` | none |
| 3.7 | `.agents/skills/subagents/mcp-security-auditor.md` | `.agents/skills/grilling/SKILL.md` |
| 3.8 | `.agents/skills/subagents/mcp-server-architect.md` | none |
| 3.9 | `.agents/skills/subagents/mcp-testing-engineer.md` | none |
| 4.1 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 4.2 | `.agents/skills/subagents/test-automator.md` | none |
| 4.3 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 4.4 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 4.5 | `.agents/skills/subagents/test-automator.md` | none |
| 4.6 | `.agents/skills/subagents/mcp-testing-engineer.md` | none |
| 4.7 | `.agents/skills/subagents/typescript-expert.md` | none |
| 4.8 | `.agents/skills/subagents/test-automator.md` | none |
| 4.9 | `.agents/skills/subagents/mcp-testing-engineer.md` | none |
| 4.10 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 4.11 | `.agents/skills/subagents/test-automator.md` | none |
| 4.12 | `.agents/skills/subagents/performance-engineer.md` | none |
| 4.13 | `.agents/skills/subagents/test-automator.md` | none |
| 4.14 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 5 | `.agents/skills/subagents/code-reviewer.md` | none |
| 6.1 | `.agents/skills/subagents/test-automator.md` | `.agents/skills/grilling/SKILL.md` |
| 6.2 | `.agents/skills/subagents/mcp-testing-engineer.md` | none |
| 6.3 | `.agents/skills/subagents/mcp-testing-engineer.md` | none |
| 6.4 | `.agents/skills/subagents/typescript-expert.md` | none |
| 6.5 | `.agents/skills/subagents/test-automator.md` | none |
| 7.1 | `.agents/skills/subagents/mcp-server-architect.md` | none |
| 7.2 | `.agents/skills/subagents/mcp-server-architect.md` | none |
| 7.3 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 7.4 | `.agents/skills/subagents/test-automator.md` | none |
| 7.5 | `.agents/skills/subagents/test-automator.md` | none |
| 7.6 | `.agents/skills/subagents/test-automator.md` | none |
| 7.7 | `.agents/skills/subagents/test-automator.md` | none |
| 7.8 | `.agents/skills/subagents/mcp-testing-engineer.md` | none |
| 7.9 | `.agents/skills/subagents/performance-engineer.md` | none |
| 7.10 | `.agents/skills/subagents/test-automator.md` | none |
| 7.11 | `.agents/skills/subagents/test-automator.md` | none |
| 7.12 | `.agents/skills/subagents/security-auditor.md` | none |
| 8 | `.agents/skills/subagents/code-reviewer.md` | none |
| 9.1 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 9.2 | `.agents/skills/subagents/test-automator.md` | none |
| 9.3 | `.agents/skills/subagents/test-automator.md` | none |
| 9.4 | `.agents/skills/subagents/typescript-expert.md` | none |
| 9.5 | `.agents/skills/subagents/test-automator.md` | none |
| 9.6 | `.agents/skills/subagents/mcp-security-auditor.md` | none |
| 9.7 | `.agents/skills/subagents/security-auditor.md` | none |
| 10 | `.agents/skills/subagents/code-reviewer.md` | none |
| 11.1 | `.agents/skills/subagents/typescript-expert.md` | none |
| 11.2 | `.agents/skills/subagents/test-automator.md` | none |
| 11.3 | `.agents/skills/subagents/mcp-server-architect.md` | none |
| 11.4 | `.agents/skills/subagents/mcp-testing-engineer.md` | none |
| 11.5 | `.agents/skills/subagents/typescript-expert.md` | none |
| 11.6 | `.agents/skills/subagents/deployment-engineer.md` | none |
| 11.7 | `.agents/skills/subagents/mcp-deployment-orchestrator.md` | none |
| 11.8 | `.agents/skills/subagents/api-documenter.md` | none |
| 11.9 | `.agents/skills/subagents/api-security-audit.md` | none |
| 11.10 | `.agents/skills/subagents/deployment-engineer.md` | none |
| 12 | `.agents/skills/subagents/code-reviewer.md` | none |
| 13.1 | `.agents/skills/subagents/mcp-registry-navigator.md` | `.agents/skills/grilling/SKILL.md` |
| 13.2 | `.agents/skills/subagents/review-agent.md` | none |
| 14 | `.agents/skills/subagents/code-reviewer.md` | none |

## Tasks

- [x] 1. Phase A: Registry manifest, package metadata and build
  - [x] 1.1 Create `server.json` and the version sync script
    - Add `server.json` at the repository root with `$schema`, `name`, `description` (at most 100 characters), `version`, `repository`, and one npm `packages` entry with `transport.type` `stdio`
    - List `FHIR_BASE_URL` (required), secret variables `FHIR_TOKEN`, `TERMINOLOGY_TOKEN`, `AUDIT_HASH_KEY`, `AUTH_TOKEN`, and `TERMINOLOGY_BASE_URL`, `PHI_MODE`, `ENABLE_AUDIT`, `MCP_SERVICE_PRINCIPAL_ID`, `MCP_SERVICE_PRINCIPAL_SCOPES`, `AUDIT_SINK`
    - Describe `PHI_MODE` as: `safe` masks PHI, `trusted` disables masking
    - Add `scripts/sync-manifest-version.mjs` that copies the Server `package.json` version into both `server.json` version fields and fails on mismatch in check mode
    - _Requirements: 1.1, 1.2, 1.3, 1.5, 4.10; Findings: B-1, M-6, H-1, M-8_
    - _Agent: `mcp-registry-navigator` | Skills: `none` | Load and verify before start_

  - [x] 1.2 Complete Server `package.json` metadata, README and LICENSE
    - Add `mcpName` equal to the manifest `name`, `license` MIT, `repository` with `directory`, `publishConfig` (public access, npm registry), `keywords`, `engines`, and `types` if library use is kept
    - Fix root `package.json` `repository.url` to the real GitHub URL
    - Add `packages/mcp-fhir-server/README.md` (install, `npx` usage, env variable table, identity requirement for PHI reads, link to the security document) and a copy of the MIT `LICENSE`
    - _Requirements: 1.4, 1.6, 1.7, 1.8, 1.9, 1.10, 2.8; Findings: B-2, H-4, M-2, M-3, M-5, L-1, L-6_
    - _Agent: `mcp-registry-navigator` | Skills: `none` | Load and verify before start_

  - [x] 1.3 Build config and tarball contents
    - Add `tsconfig.build.json` excluding `src/tests/**` and `src/test-http-integration.js`, with `removeComments` enabled
    - Add `prepublishOnly` running the build; update `files` to exclude `dist/tests`, `*.map` (keep `*.d.ts` only if library use is intended)
    - Add `cross-env` as an exact-pinned devDependency for `start:http` and `test:http`; declare `eventsource` and `node-fetch` as pinned devDependencies and remove the runtime `npm install` call in the HTTP test script
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7; Findings: H-3, M-1, M-10, M-15_
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_

- [x] 2. Checkpoint - Phase A
  - Confirm `npm pack --dry-run -w @fhir-mcp/server` lists `dist/index.js`, `README.md`, `LICENSE` and no `dist/tests` entry. Ensure all tests pass, ask the user if questions arise.
  - _Agent: `code-reviewer` | Skills: `none` | Load and verify before start_

- [x] 3. Phase B: Authorization gate, input validation and provider path safety
  - [x] 3.1 Add `src/providers/url-safety.ts` and use it in both providers' URL building
    - Implement `assertSafeResourceType` (`^[A-Z][A-Za-z]{1,63}$`), `assertSafeResourceId`, `buildResourcePath` (`encodeURIComponent` per segment), `assertSafeIfMatch` (`^[A-Za-z0-9\-_.]{1,64}$`)
    - Reject `..`, `/`, `?`, `#` and leading `//` before any network request
    - Build read URLs with `URLSearchParams`; validate each `elements` entry with `isValidElementParam`
    - _Requirements: 3.5, 3.6, 3.10, 3.11; Findings: B-4, M-23, M-26_
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_

  - [x] 3.2 Write property test for path construction
    - **Property 4: Resource path construction never escapes its segment and round-trips cleanly**
    - **Validates: Requirements 3.5, 3.6**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 3.3 Implement `src/tools/security-gate.ts` (`authorizeAndPrepare`)
    - Implement `GateRequest` and `GateDecision`; order: require `connectionId`, resolve Principal, check permission, write-type equality and allow-list, separate restricted grant, run `SecurityMiddleware.processRequest` keyed on `connectionId`, mint one `traceId`
    - Return `validatedInput` as the only input passed onward; parse arguments with one schema first and return the fixed `Invalid arguments` message when invalid
    - Run identity and scope checks before validation
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.7, 3.8, 3.12, 6.1, 6.2, 7.1; Findings: B-4, M-18, M-20, M-24, L-19_
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_

  - [x] 3.4 Harden `InputValidator`
    - Make `validateSearchParams` the production path: key pattern, bounded values, `_count` at most 1000, reject `_include`, `_revinclude`, `_has`, `_filter` unless `allowAdvancedSearchParams`
    - Validate `elements` entries; remove the SQL deny-list from FHIR REST parameter validation; enforce body size and depth limits before sanitisation; return the sanitised copy or remove the unused sanitiser and stop altering clinical text
    - Delete the validation cache, or bound it by size and TTL with a short digest key that excludes caller resources
    - _Requirements: 3.9, 3.10, 3.12, 3.13, 3.14, 7.4; Findings: M-23, M-24, M-26, H-10_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

  - [x] 3.5 Write property test for write-tool type validation
    - **Property 3: Write-tool type validation accepts only matching, allow-listed types**
    - **Validates: Requirements 3.3, 3.4**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 3.6 Write property test for search parameter validation
    - **Property 5: Search parameter validation accepts only well-shaped params**
    - **Validates: Requirements 3.9, 3.10**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 3.7 Tighten identity scopes and emergency access
    - Accept one local scope spelling per grant, or reject `patient/*` and `user/*` prefixes until compartment enforcement exists
    - Construct the authorization engine with `allowEmergencyAccess` set to `false` and delete the unreachable emergency-grant code
    - _Requirements: 3.15, 3.16; Findings: M-19, L-14_
    - _Agent: `mcp-security-auditor` | Skills: `grilling` | Load and verify before start_

  - [x] 3.8 Rewire all eight tool handlers to the gate and hardened providers
    - Call `authorizeAndPrepare()` first in every handler of `fhir-tools.ts` and `terminology-tools.ts` (including `fhir.capabilities` and terminology tools with permission `none`); use only `validatedInput` for provider calls
    - Pass a stable per-connection id and remote address from `index.ts` and `http.ts` into the Tool_Layer
    - Replace `any` in dispatcher inputs with schema-inferred types where touched
    - _Requirements: 3.1, 3.2, 3.7, 3.8, 6.1; Findings: B-4, M-18, M-20, L-19_
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_

  - [x] 3.9 Write unit tests for the write-authorization matrix
    - Cover no identity, read-only identity, write identity, mismatched types, and path strings `../x`, `a/b`, `a?b`, `a#b`, `//host/x`
    - _Requirements: 3.17; Findings: B-4_
    - _Agent: `mcp-testing-engineer` | Skills: `none` | Load and verify before start_

- [x] 4. Phase B: PHI masking coverage
  - [x] 4.1 Make the classifier structure-aware
    - In `determineFinalPHILevel`, raise NONE_Level_Type resources with `contained`, `text.div` or attachment `data` to IDENTIFIABLE
    - Exclude top-level `id` from `hasDirectIdentifiers` (or remove MINIMAL) and record the chosen `Organization` behaviour in a test
    - _Requirements: 4.2, 4.16; Findings: B-3, L-9_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

  - [x] 4.2 Write property test for structure-aware classification
    - **Property 2: NONE-level classification is structure-aware, not type-only**
    - **Validates: Requirements 4.2**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 4.3 Run structural masking for every allowed type in `PhiGuard`
    - Stop skipping the masking engine at level NONE; apply the RESTRICTED rule set when nested rule selection throws
    - Delete the public `maskResource` method and helpers (or delegate to the authorization engine); delete `narrative-scrubber.ts` and the `scrub` policy from the published build
    - _Requirements: 4.1, 4.13, 4.17, 4.18; Findings: B-3, L-7, L-10, L-17_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

  - [x] 4.4 Add masking passes to `PHIMaskingEngine`
    - Mask any object with `value` plus `system`, `use` or `type` at any depth outside a Coding
    - Strip `identifier` and `display` from Reference-shaped objects without a string `reference`
    - Extend free-text elements with string `value[x]`, `patientInstruction`, `conclusion`, `summary`, `notes`
    - Where Safe Harbor is a goal, generalise dates to year and remove `deceased*` and `multipleBirth*`
    - _Requirements: 4.4, 4.5, 4.6, 4.15; Findings: H-7, L-8_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

  - [x] 4.5 Write property test for masking leak prevention
    - **Property 1: Masking never leaks a canary from an authorized response**
    - Use arbitraries that place the Canary in free text, Identifier-shaped objects, bare References, attachments, `contained` and `text.div`
    - **Validates: Requirements 4.1, 4.2, 4.4, 4.5, 4.6**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 4.6 Write golden tests for each H-7 probe case
    - Cover `valueString`, component `valueString`, `patientInstruction`, `requisition`, `requester.identifier`, `basedOn.identifier`, `groupIdentifier`
    - _Requirements: 4.7; Findings: H-7_
    - _Agent: `mcp-testing-engineer` | Skills: `none` | Load and verify before start_

  - [x] 4.7 Fix terminology handlers (`terminology-tools.ts`, `fhir.capabilities`)
    - Return the fixed `ExpandProjection` (`url`, `version`, `total`, `contains[].system/code/display`) from `terminology.expand`, with total `0` when `contains` is absent
    - Default a missing CapabilityStatement `interaction` to an empty list
    - Select `terminology.lookup` `value[x]` by key presence so `false` and `0` survive
    - _Requirements: 4.3, 12.8, 12.9, 12.10; Findings: B-3, M-29_
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_

  - [x] 4.8 Write property test for lookup value preservation
    - **Property 18: Terminology lookup preserves every present value, including falsy ones**
    - **Validates: Requirements 12.10**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 4.9 Write unit tests for the three M-29 cases
    - One test each: expand without `contains`, capabilities entry without `interaction`, lookup with `valueBoolean: false` and `valueInteger: 0`
    - _Requirements: 12.8, 12.9, 12.10, 12.11; Findings: M-29_
    - _Agent: `mcp-testing-engineer` | Skills: `none` | Load and verify before start_

  - [x] 4.10 Limit search reply metadata
    - Omit `total` when any entry was suppressed; omit or rewrite the upstream `next` link to a server-side cursor; include `suppressedCount` only when the Principal's scope allows the type
    - _Requirements: 4.11; Findings: M-11_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

  - [x] 4.11 Write property test for search reply metadata
    - **Property 6: Search replies never over-disclose suppressed-result metadata**
    - **Validates: Requirements 4.11**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 4.12 Bound the classifier cache
    - Bound `PHIClassifier` cache by size and TTL (or remove it) and key it with a digest of at least 128 bits
    - _Requirements: 4.12; Findings: M-12_
    - _Agent: `performance-engineer` | Skills: `none` | Load and verify before start_

  - [x] 4.13 Write property test for cache bound
    - **Property 7: The PHI classification cache stays bounded under any insertion sequence**
    - **Validates: Requirements 4.12**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 4.14 Add `src/startup-config.ts` with `PHI_MODE=trusted` controls
    - In `trusted` mode write a stderr warning and an audit record `phi_masking_disabled`, and require `PHI_TRUSTED_MODE_ACK=true` or exit
    - Expose `validateStartup()` for both entry points and call it from `index.ts`
    - _Requirements: 4.8, 4.9; Findings: H-8_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

- [x] 5. Checkpoint - Phase B security core
  - Ensure all tests pass, ask the user if questions arise.
  - _Agent: `code-reviewer` | Skills: `none` | Load and verify before start_

- [x] 6. Phase B: Tests and quality gate
  - [x] 6.1 Make the Quality_Gate green and honest
    - Fix the 8 known failing tests (code or test) and empty `test-baseline.json` `knownFailures`; record the Organization policy decision
    - Set per-directory coverage thresholds in `jest.config.js` at levels the suite meets; call `.unref()` on the authorization engine cleanup interval or add `dispose()`; drop `forceExit`
    - _Requirements: 9.1, 9.2, 9.3, 9.11; Findings: H-12, H-13, L-9, L-22_
    - _Agent: `test-automator` | Skills: `grilling` | Load and verify before start_

  - [x] 6.2 Add response-path and handler-level suites
    - Using real `PhiGuard`, `SecurityMiddleware` and `AuditLogger`, plant the Canary in NONE_Level_Type carriers, a `terminology.expand` reply and a search with `total` and `next`; assert absence from reply and audit output
    - Run `handleRead`, `handleSearch`, `handleCreate` against a stub Provider and assert on the client payload and audit record
    - _Requirements: 9.7, 9.8; Findings: H-13, B-3, M-11, M-33_
    - _Agent: `mcp-testing-engineer` | Skills: `none` | Load and verify before start_

  - [x] 6.3 Migrate the golden corpus
    - Run the five `permissive` cases through `path: guard`, `mode: safe` with the matching user; add an anonymous-caller case and a NONE_Level_Type carrier case
    - State in corpus and harness comments that any `true` in `canaryLeaks` is a regression
    - _Requirements: 9.9, 9.10; Findings: M-16, L-13_
    - _Agent: `mcp-testing-engineer` | Skills: `none` | Load and verify before start_

  - [x] 6.4 Tighten typing in tool handlers
    - Replace `any` in tool handler signatures with schema-inferred types; make `no-explicit-any` an error for `src/tools` and `src/security`
    - _Requirements: 9.12; Findings: L-23_
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_

  - [x] 6.5 Raise coverage thresholds
    - Raise thresholds to 80 percent for `src/security/**` and `src/http.ts` once the suites in Tasks 6.2, 7.8 and 11.4 are in place
    - _Requirements: 9.3; Findings: H-12, H-13_
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

- [x] 7. Phase C: HTTP transport, SDK and rate limiter
  - [x] 7.1 Upgrade `@modelcontextprotocol/sdk` and `zod`
    - Pin the current 1.x SDK with an exact version and upgrade `zod` together; adapt `index.ts` and `http.ts` to the new server and transport constructors
    - _Requirements: 8.1, 8.2, 8.4; Findings: H-5_
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_

  - [x] 7.2 Harden the `http.ts` listener
    - Fail startup on unset or short `AUTH_TOKEN` unless `ALLOW_UNAUTHENTICATED_HTTP=true`; bind to `127.0.0.1` by default with a documented `HOST`; apply Host and Origin allow-lists (403)
    - Wrap the whole listener in `try`/`catch`, parse URLs against `http://localhost`, handle `connect()` and `handlePostMessage()` rejections, register an `unhandledRejection` handler, return a fixed `400 Bad Request` text/plain for invalid JSON
    - Send `nosniff` and `no-store`; correct or remove the security-header manager (no self-attesting headers, no `X-XSS-Protection`, no `preload` over HTTP, CORS only for an allow-list); call `validateStartup()`
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.6, 5.7, 5.8, 5.9, 5.10, 5.11, 5.12, 5.13, 5.14, 8.2; Findings: H-1, H-2, M-25_
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_

  - [x] 7.3 Add the session registry and token identity
    - Add `SessionRegistry` with total and per-principal caps, idle timeout and SSE keep-alive; require the same token fingerprint on POST as on session open
    - Compare `sha256` digests in constant time; map multiple `AUTH_TOKEN` values to distinct Principals
    - _Requirements: 5.15, 5.16, 5.17, 5.19; Findings: M-30, M-17_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

  - [x] 7.4 Write property test for Host and Origin allow-list
    - **Property 8: Host/Origin allow-list enforcement is a precise membership check**
    - **Validates: Requirements 5.4**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 7.5 Write property test for request handler resilience
    - **Property 9: Request handling never throws past the top-level handler**
    - Include the `Host: a b` regression followed by a successful `/healthz`
    - **Validates: Requirements 5.9**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 7.6 Write property test for malformed body responses
    - **Property 10: Malformed request bodies never echo into the response**
    - **Validates: Requirements 5.12**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 7.7 Write property test for session admission and ownership
    - **Property 11: Session admission and ownership are enforced for any call sequence**
    - **Validates: Requirements 5.15, 5.16**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 7.8 Write loopback `http.ts` integration tests
    - Cover auth on and off, bad `Host`, session reuse by another token, and startup fail-closed branches
    - _Requirements: 9.5, 5.1, 5.2; Findings: H-13_
    - _Agent: `mcp-testing-engineer` | Skills: `none` | Load and verify before start_

  - [x] 7.9 Fix the rate limiter
    - Key limits on `connectionId`; bound `requestCounts` and `suspiciousActivity` with eviction by age; `.unref()` the cleanup timer
    - Decay suspicion by elapsed time on read; apply the burst heuristic per connection; enforce time-limited blocks
    - Wire or delete the `phi_strict` bucket; make `SecurityMiddleware.reset()` clear both maps; delete `emergencyBypass` and `handleEmergencyBypass`
    - _Requirements: 6.1, 6.3, 6.4, 6.5, 6.7, 6.8, 6.9; Findings: M-18, M-22, L-15, L-14_
    - _Agent: `performance-engineer` | Skills: `none` | Load and verify before start_

  - [x] 7.10 Write property test for rate-limiter scoring
    - **Property 12: Rate-limiter scoring is a deterministic function of call timing, bounded by connection**
    - Use an injectable clock; include the 15 back-to-back calls then 15 minutes case
    - **Validates: Requirements 6.1, 6.2, 6.4, 6.5, 6.6**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 7.11 Write property test for rate-limiter map bounds
    - **Property 13: Rate-limiter internal maps stay bounded under any call volume**
    - **Validates: Requirements 6.3**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 7.12 Refresh dependencies and verify the audit
    - Run `npm audit fix` as a separate lockfile change; confirm `npm audit --omit=dev --audit-level=high --registry=https://registry.npmjs.org` exits 0 for the Server tree; leave dev-only advisories deferred
    - _Requirements: 8.3, 8.5, 8.6, 8.7; Findings: H-6, L-4_
    - _Agent: `security-auditor` | Skills: `none` | Load and verify before start_

- [x] 8. Checkpoint - Phase C
  - Ensure all tests pass, ask the user if questions arise.
  - _Agent: `code-reviewer` | Skills: `none` | Load and verify before start_

- [x] 9. Phase D: Audit integrity
  - [x] 9.1 Extend `AuditLogger`
    - Accept `userId`, `sessionId`, `traceId` in `logFhirOperation` and `logTerminologyOperation`; bound ids with `boundString`
    - Constrain `operation` to `^[a-z_]+(\.[a-z_]+)*$` (max 64, else `(unknown_tool)`) and `error` to `^[A-Za-z][A-Za-z0-9_.:-]{0,63}$`
    - Call `resolveAuditHashKey()` in the constructor and exit on a key shorter than 32 bytes; add `seq`, `bootId` and optional HMAC chain; warn at startup when `ENABLE_AUDIT=false`
    - Log `hasFilter` and `filterLength` instead of `filter`; constrain `url`, `system`, `code` before logging
    - _Requirements: 7.2, 7.5, 7.6, 7.9, 7.10, 7.11, 7.14, 7.15, 7.16, 7.20; Findings: H-9, M-8, M-14, M-21, L-12_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

  - [x] 9.2 Write property test for audit `error` values
    - **Property 15: Audit error values are always pattern-safe and never leak the raw message**
    - **Validates: Requirements 7.8, 7.9**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 9.3 Write property test for audit `operation` values
    - **Property 16: Audit operation values are always pattern-safe or the fixed placeholder**
    - **Validates: Requirements 7.10**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 9.4 Thread `traceId`, principal and error class through handlers
    - Pass the gate's `traceId`, principal id and connection id to every audit call; use `AuditLogger.errorClass(error)` at the ten M-13 sites and return fixed client messages
    - Replace the `Unknown tool: ${name}` message with a fixed message in both dispatchers
    - Refuse Write_Tools in the gate when audit is disabled
    - _Requirements: 7.1, 7.3, 7.8, 7.10, 7.16; Findings: H-9, M-13, M-14, M-21_
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_

  - [x] 9.5 Write property test for per-request audit correlation
    - **Property 14: One request's audit records always share one traceId and one userId**
    - Include the create-then-update case
    - **Validates: Requirements 7.1, 7.2, 7.3**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 9.6 Route diagnostics through the audit logger
    - Replace `console.warn` in the rate limiter and middleware with `AuditLogger.log` and allow-listed keys; add a structural guard test flagging `console.*` outside `audit-logger.ts` and the startup banner
    - Delete or implement the excessive-PHI-access stub with a bounded per-Principal counter; record flagged-but-allowed requests as `success: true` with a `flag` field; use UTC or a configured time zone for off-hours checks
    - _Requirements: 7.18, 7.19, 7.21, 7.22; Findings: L-11, L-16_
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_

  - [x] 9.7 Remove identifier-shaped values from comments and scripts
    - Replace the 9-digit value and hash prefix in the `audit-logger.ts` comment, `docs/SECURITY.md` and `scripts/lane-h-e2e.mjs` with the synthetic Canary or an obvious placeholder
    - _Requirements: 7.12, 15.5; Findings: M-15_
    - _Agent: `security-auditor` | Skills: `none` | Load and verify before start_

- [x] 10. Checkpoint - Phase D
  - Ensure all tests pass, ask the user if questions arise.
  - _Agent: `code-reviewer` | Skills: `none` | Load and verify before start_

- [x] 11. Phase E: Providers, pipelines, docs, bridge and Compose
  - [x] 11.1 Harden the providers' HTTP clients
    - Set `maxRedirects: 0` (or refuse origin change), `maxContentLength` and `maxBodyLength` at most 5 MB; map upstream errors to fixed classes
    - _Requirements: 12.1, 12.2; Findings: M-27_
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_

  - [x] 11.2 Write property test for redirect and body-size limits
    - **Property 17: Providers never follow a redirect or buffer past the configured cap**
    - **Validates: Requirements 12.1, 12.2**
    - _Agent: `test-automator` | Skills: `none` | Load and verify before start_

  - [x] 11.3 Validate upstream configuration at startup
    - Parse `FHIR_BASE_URL` and `TERMINOLOGY_BASE_URL` with `new URL()`; exit on unset base URL without `FHIR_ALLOW_PUBLIC_DEMO=true`, a token with a default URL, `http:` on a non-loopback host without `ALLOW_INSECURE_UPSTREAM=true`, or embedded credentials
    - Print only `origin` plus `pathname` in the banner; add one test per branch
    - _Requirements: 12.3, 12.4, 12.5, 12.6, 12.7; Findings: M-28, L-18_
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_

  - [x] 11.4 Write provider tests against a stub server
    - Cover redirect, oversized body, timeout and hostile ids; terminology tool error replies and rate-limiter keys and blocks
    - _Requirements: 9.6; Findings: H-13_
    - _Agent: `mcp-testing-engineer` | Skills: `none` | Load and verify before start_

  - [x] 11.5 Single-source the version and update the changelog
    - Read the version from `package.json` in `index.ts` and `http.ts` (generated `src/version.ts`); add a dated entry for the published version in `CHANGELOG.md`, noting the audit field validation change
    - _Requirements: 11.1, 11.2; Findings: M-6_
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_

  - [x] 11.6 Update `.github/workflows/ci.yml`
    - Add a pull-request dry-run job: `npm pack --dry-run` asserting `dist/index.js` and no `dist/tests/`, `mcp-publisher validate`, `npm audit --omit=dev --audit-level=high`; set `permissions: contents: read`; move the network smoke step to a scheduled workflow or mark it `continue-on-error`; align the Node matrix with `engines`; include the integration branch pattern
    - _Requirements: 10.6, 10.11, 10.15, 10.18, 10.19, 2.8; Findings: H-14, M-35, M-36, L-24, L-25, L-6_
    - _Agent: `deployment-engineer` | Skills: `none` | Load and verify before start_

  - [x] 11.7 Rewrite `.github/workflows/release.yml`
    - `verify` job (tag equals `v` plus Server and Manifest version, tag validated through `env:`, commit is ancestor of `origin/main`, `npm ci`, typecheck, test typecheck, build, lint, Quality_Gate) reusing `ci.yml` or repeating its checks
    - `publish` job in a protected environment with `concurrency: release`, `id-token: write` on this job only, `npm publish --provenance`, version-pinned `mcp-publisher` verified by Sigstore bundle, `validate`, `login github-oidc`, `publish`
    - Replace archived actions with `gh release create` or `softprops/action-gh-release` and `actions/upload-artifact@v4`; pin third-party actions to commit SHAs; fail on empty changelog notes; attach the `npm pack` tarball
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 10.7, 10.8, 10.9, 10.10, 10.12, 10.13, 10.14, 10.16, 10.20; Findings: H-14, H-15, M-34, M-35, M-36, M-6, L-24, L-26_
    - _Agent: `mcp-deployment-orchestrator` | Skills: `none` | Load and verify before start_

  - [x] 11.8 Update documentation
    - Fix security-document status lines for issues 1 to 3, the authorization-catch line, and the four broken `#known-open-security-issues` anchors
    - Document `AUDIT_HASH_KEY`, `trusted` mode effects, HTTP bind and unauthenticated behaviour, single-service-identity model (remove OAuth claims), audit completeness, write data flow to the upstream and the public demo default, pseudonymised (not de-identified) wording, and that a Principal can read every patient the upstream credentials expose
    - List all six rate-limit buckets; drop line numbers from prose; mark sample versions as placeholders; quote only current test counts
    - _Requirements: 11.3, 11.4, 11.5, 11.6, 11.7, 4.10, 4.14, 5.5, 5.18, 7.7, 7.17, 3.15, 9.4; Findings: M-7, M-17, M-28, L-2, L-3, L-8, L-13, H-8, M-8, M-21, M-19, H-12_
    - _Agent: `api-documenter` | Skills: `none` | Load and verify before start_

  - [x] 11.9 Fix the HTTP bridge example
    - Require bearer or API key on all routes except `/health` and exit when unset; strip `MCP_SERVICE_PRINCIPAL_*` from the child environment unless the caller is authenticated; use `cors` with a configured allow-list; bind `127.0.0.1` by default
    - Per-limiter stores keyed on identity or socket address, `trust proxy` only from explicit configuration, `NODE_ENV` production unless `development`, no `stack`, field names only in validation errors, no `originalUrl`; remove or allow-list the generic `/tools/:toolName` route; make `REQUIRE_HTTPS` effective
    - Match the Server's argument shape, send `initialize` once, restart the child with back-off; refresh the Express dependency chain; set `private: true` in every example `package.json`; mark the bridge README as an unsupported example not safe for PHI
    - _Requirements: 14.1, 14.2, 14.3, 14.4, 14.5, 14.8, 14.9, 14.10, 14.11, 14.12, 14.13, 14.14, 14.15, 14.16; Findings: B-5, H-11, M-9, M-31, M-32, L-20, L-21_
    - _Agent: `api-security-audit` | Skills: `none` | Load and verify before start_

  - [x] 11.10 Fix `docker-compose.yml` and the root `Dockerfile`
    - Use `${REDIS_PASSWORD:?REDIS_PASSWORD must be set}` or remove the unused `redis` service; default `CMD` runs the stdio Server
    - _Requirements: 14.5, 14.6, 14.7; Findings: B-5, B-6_
    - _Agent: `deployment-engineer` | Skills: `none` | Load and verify before start_

- [x] 12. Checkpoint - Phase E
  - Ensure all tests pass, ask the user if questions arise.
  - _Agent: `code-reviewer` | Skills: `none` | Load and verify before start_

- [x] 13. Phase F: Traceability and sign-off
  - [x] 13.1 Add `scripts/verify-publish-readiness.mjs` and a maintainer checklist
    - Script checks: pack contents (only runtime modules, `package.json`, `README.md`, `LICENSE`), version agreement across `package.json`, `server.json` and `mcpName`, no 9-digit identifier, phone-shaped or credential-shaped string in source, tests, docs and comments, `.claude/settings.local.json` untracked
    - Add `.kiro/specs/mcp-registry-publish-remediation/maintainer-checklist.md` for the non-code confirmations: npm scope and publish rights, registry namespace and auth method, whether the original identifier was real (answer recorded without reproducing it), `package-lock.json` change, registry URL, `server.json` schema fetch, Registry docs re-check, `GITHUB_TOKEN` and branch protection, secret scanning with push protection, one run of root lint, typecheck, `test:e2e`, `test:http`
    - _Requirements: 13.1, 13.2, 13.3, 13.4, 13.5, 13.6, 13.7, 13.8, 13.9, 13.10, 13.11, 10.17, 7.13, 15.5, 15.6; Findings: M-4, L-5, B-2, M-3, M-15, B-1, M-35_
    - _Agent: `mcp-registry-navigator` | Skills: `grilling` | Load and verify before start_

  - [x] 13.2 Generate `traceability.md`
    - Add a table with one row per finding (B-1 to B-6, H-1 to H-15, M-1 to M-36, L-1 to L-26) naming the requirement, changed files and closing test; record reason, approver and downgraded severity for accepted findings, and a follow-up reference for deferred ones (for example L-4)
    - Re-run the review evidence commands and record the Publish-Readiness Verdict (PASS or remaining Blockers)
    - _Requirements: 15.1, 15.2, 15.3, 15.4; Findings: all_
    - _Agent: `review-agent` | Skills: `none` | Load and verify before start_

- [x] 14. Final checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.
  - _Agent: `code-reviewer` | Skills: `none` | Load and verify before start_

- [x] 15. Support all FHIR R4 resource types (user-requested extension)
  - [x] 15.1 Derive the resource-type allow-list and PHI matrix for all R4 resources
    - Replace the hard-coded 20-type list in `InputValidator.isValidResourceType` with a single source of truth covering all 145 R4 resource names (generated or checked into one module, with a unit test that compares it with the R4 spec list).
    - Give every R4 type an explicit PHI level in `RESOURCE_PHI_MATRIX`: clinical and patient-linked types IDENTIFIABLE, administrative and organizational types MINIMAL, conformance and terminology types NONE, financial types RESTRICTED. Keep the fail-closed RESTRICTED default for names outside R4.
    - Keep the allow-list and the matrix in step: a unit test fails when a type is in one and not the other.
    - Decide per type how `DocumentReference` and `Person` behave; preserve the existing e2e L9 expectation only if the new policy still blocks `DocumentReference`, otherwise update it with a stated reason.
    - Update README, docs/SECURITY.md, server.json description if needed, and the traceability notes.
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_
  - [x] 15.2 Verify masking per category with tests and a live HAPI sweep
    - Add golden or unit cases for at least one resource per category and per newly added clinical type with identifier-shaped values, free text and references; assert the canary is absent.
    - Run a read sweep over all R4 types on the public HAPI server (paced to avoid the rate limiter, fresh connection per batch) and report types that return errors, leaks or empty shells.
    - _Agent: `mcp-testing-engineer` | Skills: `none` | Load and verify before start_

- [x] 16. Architecture improvements (from architecture_selection.md, Candidate A: staged tool pipeline)
  - [x] 16.1 Single resource policy and a single authorization authority (F3, F4)
    - Add `levelOf(type)`, `isWritable(type)` and `requiredReadGrant(type)` to the R4 catalog module and replace the six `matrix[type] or RESTRICTED` lookups (classifier twice, masking engine, `fhir-tools.ts`, audit logger, gate).
    - Add a structural test that fails when `RESOURCE_PHI_MATRIX` is imported outside the catalog module.
    - Remove the `admin:*`, `admin` role and `phiAccessLevel` grants from `PHIAuthorizationEngine` so the gate is the only authorization authority; keep masking decisions in the engine. Add a test that a Principal with only gate-granted permissions behaves identically before and after.
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_
  - [x] 16.2 One composition root (F1)
    - Extract `createCore(config)` returning providers, guard, middleware, identity, audit and both tool classes. `index.ts` and `http.ts` call it and differ only in transport and identity binding.
    - Delete the duplicate `setupHandlers`, tool lists and `phi_strict` wiring from the entry points; keep behaviour and the existing loopback and startup tests green.
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_
  - [x] 16.3 Tool registry with schemas generated from zod (F2, F6)
    - Describe each tool once as `{name, permission, schema, executor}`. Generate the `tools/list` JSON Schema from the zod schema and drive dispatch and the gate from the same record; keep the fixed `Unknown tool` reply.
    - Add a test that every tool in `tools/list` has a registry entry and that each published schema accepts the same inputs the zod schema accepts for a sample set.
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_
  - [x] 16.4 Pipeline runner (F2)
    - Move gate, rate limit, validation, masking and audit emission into one runner that calls the executor. Executors receive only validated input and return only unmasked upstream data for the runner to mask.
    - Add a structural test that every registered tool executes through the runner and that no executor imports the gate, guard or audit logger directly. Keep the audit correlation property test (9.5) and the response-path suite green.
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_
  - [x] 16.5 Typed denial reasons (F10)
    - Let the rate-limit stage return a distinct fixed client message (for example "Rate limit exceeded, retry later") while permission, validation and audit denials stay `Access denied` or `Invalid arguments`. The audit record keeps the reason code.
    - Update the e2e expectations, tests and docs that assume one denial text.
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_
  - [x] 16.6 One validation system (F5)
    - Fold the search-param, body-limit, element and type-equality rules into the zod schemas, then remove the Joi path from `InputValidator` and the `joi` dependency. Keep property tests 3.5 and 3.6 and the write-authorization matrix green, and re-run `npm audit` for the production tree.
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_
  - [x] 16.7 Split the large modules (F7, F8)
    - Split `phi-masking-engine.ts` into named pass files with one rule table each (structural, identifier, free text, id-shaped strings, safe harbor, nested). Split `audit-logger.ts` into record shaping, key and chain handling, and the sink. Move the security-header manager into the transport.
    - No behaviour change: the golden corpus, property tests and coverage thresholds must pass unchanged.
    - _Agent: `typescript-expert` | Skills: `none` | Load and verify before start_
  - [x] 16.8 Remove dead emergency code (F9)
    - Delete `isEmergencyAccess`, the `emergency` rate bucket and their tests and docs references; update `traceability.md` for the Requirement 6.9 and 7.18 notes.
    - _Agent: `mcp-security-auditor` | Skills: `none` | Load and verify before start_
  - [ ]* 16.9 State store interface (optional, only if multi-instance HTTP or a restart-safe audit chain is wanted)
    - Introduce a `StateStore` interface for sessions, rate counters and the audit chain head with the in-memory implementation as the default. No behaviour change; document the single-instance constraint if the task is skipped.
    - _Agent: `mcp-server-architect` | Skills: `none` | Load and verify before start_

## Notes

- Tasks marked with `*` are optional and can be skipped for a faster MVP, but Properties 1, 2 and 9 are the highest-value tests
- Each task references requirement clauses and finding IDs for traceability
- Property tests use `fast-check` with at least 100 runs and an injectable clock for timing properties
- Findings in Requirements 5.5, 8.6, 10.17 and Requirement 13 that need Maintainer action are captured as checklist items in Task 13.1
- Dev-only advisories (L-4) are deferred, not blocking

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "1.2", "3.1", "3.4", "4.1", "4.4", "7.9", "9.1"] },
    { "id": 1, "tasks": ["1.3", "3.2", "3.5", "3.6", "3.7", "4.2", "4.6", "4.12", "7.10", "7.11", "9.2", "9.3", "9.7"] },
    { "id": 2, "tasks": ["3.3", "4.3", "4.7", "4.13", "7.1"] },
    { "id": 3, "tasks": ["3.8", "4.5", "4.8", "4.9"] },
    { "id": 4, "tasks": ["3.9", "4.10", "4.14"] },
    { "id": 5, "tasks": ["4.11", "7.2", "9.4"] },
    { "id": 6, "tasks": ["6.1", "6.4", "7.3", "7.4", "7.5", "7.6", "9.5", "9.6", "11.1"] },
    { "id": 7, "tasks": ["6.2", "6.3", "7.7", "7.8", "7.12", "11.2", "11.3", "11.4", "11.10"] },
    { "id": 8, "tasks": ["11.5", "11.6", "11.9"] },
    { "id": 9, "tasks": ["11.7", "11.8"] },
    { "id": 10, "tasks": ["6.5", "13.1"] },
    { "id": 11, "tasks": ["13.2"] },
    { "id": 12, "tasks": ["15.1"] },
    { "id": 13, "tasks": ["15.2", "16.1"] },
    { "id": 14, "tasks": ["16.2", "16.8"] },
    { "id": 15, "tasks": ["16.3"] },
    { "id": 16, "tasks": ["16.4", "16.6"] },
    { "id": 17, "tasks": ["16.5", "16.7"] },
    { "id": 18, "tasks": ["16.9"] }
  ]
}
```
