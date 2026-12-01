# Requirements Document

## Introduction

This feature is a pre-publication code review of the FHIR MCP server repository, performed before publishing to the official MCP Registry (https://modelcontextprotocol.io/). The publish target is the npm package `@fhir-mcp/server` plus a `server.json` manifest. The review covers publish-readiness (packaging, metadata, documentation, CI) and a deep review of `packages/mcp-fhir-server/src` (PHI handling, authorization, audit, rate limiting, security modules, providers, HTTP transport, tests). The `packages/examples/http-bridge` package is likely in scope. The output is a report only, containing prioritized findings with severity and suggested fixes. No code changes are made.

Known workspace findings at the start of the review: no `server.json` exists; `package.json` has no `mcpName`; the repository URL is a placeholder; the root package is private; `@fhir-mcp/server` lacks license, repository, publishConfig, keywords and engines fields; no per-package README or LICENSE exists; `@modelcontextprotocol/sdk` is pinned to `^0.5.0`; the `start:http` and `test:http` scripts use shell-style environment variables that break on Windows; stray root test scripts exist; CI and release workflows exist.

## Glossary

- **Review_Report**: The single markdown document produced by the review, containing all findings.
- **Reviewer**: The agent or person performing the review and authoring the Review_Report.
- **Finding**: One identified issue, recorded with an identifier, severity, location, description, and suggested fix.
- **Severity**: A classification of a Finding as one of Blocker, High, Medium, or Low.
- **Blocker**: A Severity for a Finding that prevents publication to the MCP_Registry or exposes PHI.
- **MCP_Registry**: The official Model Context Protocol registry at https://modelcontextprotocol.io/.
- **Server_Package**: The npm package `@fhir-mcp/server` located at `packages/mcp-fhir-server`.
- **Server_Manifest**: The `server.json` file required by the MCP_Registry to describe the published server.
- **Server_Source**: All files under `packages/mcp-fhir-server/src`.
- **Security_Modules**: The files under `packages/mcp-fhir-server/src/security`.
- **Providers**: The files under `packages/mcp-fhir-server/src/providers`.
- **HTTP_Transport**: The HTTP server implementation in `packages/mcp-fhir-server/src/http.ts`.
- **HTTP_Bridge**: The example package at `packages/examples/http-bridge`.
- **PHI**: Protected health information handled or exposed by the Server_Source.
- **CI_Workflows**: The GitHub Actions files `.github/workflows/ci.yml` and `.github/workflows/release.yml`.
- **Evidence**: A file path with line range, command output, or test result that supports a Finding.

## Requirements

### Requirement 1: Registry Publish Readiness

**User Story:** As a maintainer, I want the publish-readiness of the Server_Package assessed against MCP_Registry requirements, so that I can publish without rejection.

#### Acceptance Criteria

1. THE Reviewer SHALL verify the MCP_Registry publishing requirements against the current official MCP_Registry documentation before recording Findings.
2. WHEN the Server_Manifest is absent, THE Reviewer SHALL record a Blocker Finding that specifies the required `server.json` fields.
3. WHEN `mcpName` is absent from the Server_Package `package.json`, THE Reviewer SHALL record a Blocker Finding that specifies the required `mcpName` value format.
4. WHEN the repository URL in any `package.json` is a placeholder, THE Reviewer SHALL record a Finding that specifies the corrected URL field.
5. THE Reviewer SHALL assess the `license`, `repository`, `publishConfig`, `keywords`, `engines`, `files`, `bin`, and `main` fields of the Server_Package `package.json`.
6. THE Reviewer SHALL assess whether the root package being private affects the publish workflow of the Server_Package.
7. THE Reviewer SHALL assess whether the Server_Package tarball contents, as determined by `npm pack --dry-run`, include only intended files.

### Requirement 2: Documentation and Licensing

**User Story:** As a maintainer, I want the documentation and licensing of the Server_Package reviewed, so that registry users receive accurate package information.

#### Acceptance Criteria

1. WHEN the Server_Package has no README or LICENSE file in its own directory, THE Reviewer SHALL record a Finding that identifies the missing files.
2. THE Reviewer SHALL compare the documented tools, configuration options, and environment variables in the `docs` directory against the Server_Source.
3. IF a documented behavior does not match the Server_Source, THEN THE Reviewer SHALL record a Finding that cites Evidence from both the document and the source.
4. THE Reviewer SHALL assess `CHANGELOG.md` for consistency with the Server_Package version.

### Requirement 3: Dependencies and Build Scripts

**User Story:** As a maintainer, I want dependencies and build scripts reviewed, so that the published package installs and runs on supported platforms.

#### Acceptance Criteria

1. THE Reviewer SHALL assess the `@modelcontextprotocol/sdk` version range `^0.5.0` for compatibility with current MCP_Registry and protocol requirements.
2. THE Reviewer SHALL run `npm audit` on the workspace and record each high or critical vulnerability as a Finding.
3. WHEN a script in any `package.json` uses shell-style environment variable assignment that fails on Windows, THE Reviewer SHALL record a Finding that names the script and suggests a cross-platform alternative.
4. THE Reviewer SHALL identify stray or unreferenced scripts and files at the repository root and record each as a Finding.
5. THE Reviewer SHALL assess whether the build output of the Server_Package contains the entry points referenced by `main` and `bin`.

### Requirement 4: PHI Protection Review

**User Story:** As a security owner, I want the PHI protection logic reviewed in depth, so that the published server does not leak PHI.

#### Acceptance Criteria

1. THE Reviewer SHALL review `phi-classifier.ts`, `phi-masking-engine.ts`, `phi-guard.ts`, and `narrative-scrubber.ts` for PHI that can reach tool responses unmasked.
2. THE Reviewer SHALL review the handling of FHIR resource types, contained resources, bundles, attachments, and free-text narrative fields for masking gaps.
3. IF a code path returns FHIR data to a client without passing through the masking engine, THEN THE Reviewer SHALL record a Blocker Finding that cites that code path as Evidence.
4. THE Reviewer SHALL assess whether error messages, logs, and audit entries can contain PHI values.
5. THE Reviewer SHALL assess the golden-test and canary fixtures for coverage of the masking behaviors reviewed.

### Requirement 5: Authorization, Identity and Audit Review

**User Story:** As a security owner, I want authorization, identity, and audit logic reviewed, so that access control and traceability are sound.

#### Acceptance Criteria

1. THE Reviewer SHALL review `phi-authorization-engine.ts` and `identity.ts` for authorization bypass, default-allow behavior, and identity spoofing.
2. THE Reviewer SHALL review `audit-logger.ts` for completeness of recorded events, tamper resistance, and absence of PHI values in audit entries.
3. THE Reviewer SHALL review `rate-limiter.ts`, `security-middleware.ts`, `security-headers.ts`, and `input-validator.ts` for bypass conditions and unbounded resource use.
4. IF a Security_Modules component fails open on an internal error, THEN THE Reviewer SHALL record a High or Blocker Finding that cites Evidence.
5. THE Reviewer SHALL assess the default configuration of the Security_Modules for safe values when the server is started without explicit configuration.

### Requirement 6: Providers and Transport Review

**User Story:** As a maintainer, I want the providers and transports reviewed, so that external calls and network exposure are safe.

#### Acceptance Criteria

1. THE Reviewer SHALL review the Providers for server-side request forgery, unvalidated URLs, missing timeouts, missing TLS verification, and credential handling.
2. THE Reviewer SHALL review the HTTP_Transport for authentication, CORS, request size limits, session handling, and the default bind address.
3. THE Reviewer SHALL review `index.ts` for tool schema correctness, input validation, and error handling.
4. THE Reviewer SHALL review the HTTP_Bridge for the same categories as the HTTP_Transport and record whether the HTTP_Bridge is excluded from the published package.
5. IF a secret, token, or credential is committed in the repository, THEN THE Reviewer SHALL record a Blocker Finding that cites its location without reproducing the secret value.

### Requirement 7: Tests and CI Review

**User Story:** As a maintainer, I want the tests and CI reviewed, so that the release pipeline gates publication on quality.

#### Acceptance Criteria

1. THE Reviewer SHALL run the Server_Package build and test commands and record the results as Evidence.
2. THE Reviewer SHALL assess the test suite for coverage of the Security_Modules and record untested security-relevant paths as Findings.
3. THE Reviewer SHALL assess the CI_Workflows for build, test, lint, audit, and provenance steps.
4. THE Reviewer SHALL assess `release.yml` for the npm publish step, secret usage, trigger conditions, and registry publication of the Server_Manifest.
5. IF a test or build command cannot be run in the review environment, THEN THE Reviewer SHALL state the command and the reason in the Review_Report.

### Requirement 8: Prioritized Review Report

**User Story:** As a maintainer, I want one prioritized report, so that I can plan fixes before publishing.

#### Acceptance Criteria

1. THE Reviewer SHALL produce the Review_Report as a single markdown document.
2. THE Reviewer SHALL record each Finding with an identifier, Severity, location, description, Evidence, and suggested fix.
3. THE Reviewer SHALL order Findings by Severity from Blocker to Low.
4. THE Reviewer SHALL include a summary table that counts Findings by Severity and by area.
5. THE Reviewer SHALL include a publish-readiness verdict that lists every Blocker Finding.
6. THE Reviewer SHALL distinguish verified facts, inferences, and unverified items in each Finding.
7. WHILE the review is in progress, THE Reviewer SHALL leave all source, configuration, and documentation files unmodified.
8. THE Reviewer SHALL write the Review_Report to a file under `.kiro/specs/mcp-registry-publish-review`.
