# FHIR-MCP - FHIR Model Context Protocol Server

[![TypeScript](https://img.shields.io/badge/TypeScript-5.0-blue.svg)](https://www.typescriptlang.org/)
[![Node.js](https://img.shields.io/badge/Node.js-20+-green.svg)](https://nodejs.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

FHIR-MCP is an open-source MCP (Model Context Protocol) server that lets LLMs interact with FHIR servers and HL7 terminology services behind a PHI masking layer. Its output is pseudonymised, not de-identified. It provides FHIR read/search/create/update, terminology operations, PHI classification and masking, and audit logging.

> **Status: pre-production.** This branch carries nine lanes of PHI remediation (A-I) plus fixes for four issues found by a live audit against a real FHIR server. Several of those leaks were open in every release before this branch. Three of the four audit findings are fixed; one is an undecided design question - see [Security issues found by the live audit](#security-issues-found-by-the-live-audit). Read that section before deploying against real patient data.

## Features

- **PHI protection**: rule-driven classification and masking, pseudonym tokens, fail-closed authorization
- **FHIR operations**: read and search across all 146 FHIR R4 resource types; create and update for 20 of them
- **HL7 terminology**: ValueSet expansion, CodeSystem lookup, concept translation
- **Audit logging**: structured JSON records with trace IDs, emitted on stderr by default
- **Security hardening**: baseline HTTP response headers (`nosniff`, `no-store`, frame/referrer policy; no compliance claims), multi-tier rate limiting, schema-based (zod) input validation
- **Token efficient**: field selection (`elements`), pagination
- **Interoperable**: works with HAPI FHIR, Firely and other R4/R4B servers
- **HTTP bridge**: REST API example with Docker packaging
- **Modern architecture**: ES modules, TypeScript

## Breaking change on this branch: identity is required for PHI

Before lane H, the tool layer built its `SecurityContext` without a `userId`. The measured effect against a live FHIR server was that **every IDENTIFIABLE resource was suppressed before masking**, so the masking engine never ran in production at all.

Lane H added `src/security/identity.ts` and wired a caller identity through. The consequence you will hit immediately:

**Without a configured principal, every read of an IDENTIFIABLE or RESTRICTED resource is refused with the fixed client text `Access denied` (audit reason `no_principal`) and returns no resource body.**

This is deliberate and it is fail-closed: the security gate refuses the call at the identity stage when no principal is bound, and `performComplianceChecks` (`src/security/security-middleware.ts`) blocks it again when `context.userId` is absent at those PHI levels. An unconfigured deployment behaves exactly as the old one did — denied — rather than quietly returning unmasked data.

To get resource bodies back, configure a service principal:

```bash
# PowerShell
$env:MCP_SERVICE_PRINCIPAL_ID = "svc-analytics"
$env:MCP_SERVICE_PRINCIPAL_SCOPES = "system/*.read"

# bash
export MCP_SERVICE_PRINCIPAL_ID="svc-analytics"
export MCP_SERVICE_PRINCIPAL_SCOPES="system/*.read"
```

See [Authentication & authorization](#authentication--authorization) for the full scope table and the transport-specific rules.

## Quick Start

1. **Install dependencies** (from the repository root — this is an npm workspace):

   ```bash
   npm install
   ```

2. **Build.** `dist/` is gitignored but load-bearing at runtime — see [The build trap](#the-build-trap). This step is not optional.

   ```bash
   npm run build
   ```

3. **Configure.**

   ```bash
   # bash
   export FHIR_BASE_URL="https://hapi.fhir.org/baseR4"
   export TERMINOLOGY_BASE_URL="https://tx.fhir.org/r4"
   export PHI_MODE="safe"
   export MCP_SERVICE_PRINCIPAL_ID="svc-analytics"
   export MCP_SERVICE_PRINCIPAL_SCOPES="system/*.read"
   ```

   ```powershell
   # PowerShell
   $env:FHIR_BASE_URL = "https://hapi.fhir.org/baseR4"
   $env:TERMINOLOGY_BASE_URL = "https://tx.fhir.org/r4"
   $env:PHI_MODE = "safe"
   $env:MCP_SERVICE_PRINCIPAL_ID = "svc-analytics"
   $env:MCP_SERVICE_PRINCIPAL_SCOPES = "system/*.read"
   ```

4. **Start the server:**

   ```bash
   cd packages/mcp-fhir-server
   npm start
   ```

5. **Smoke test:**

   ```bash
   node test-basic-functionality.js
   ```

## The build trap

`dist/` is listed in `.gitignore`, and it is what actually runs:

| Consumer | Path |
|---|---|
| `packages/mcp-fhir-server/package.json` `main` | `dist/index.js` |
| `packages/mcp-fhir-server/package.json` `bin.fhir-mcp` | `dist/index.js` |
| `npm start` | `node dist/index.js` |
| `npm run start:http` | `node dist/http.js` |
| `Dockerfile` runtime stage | copies `packages/*/dist` from the builder |
| MCP client config (below) | `.../dist/index.js` |

Jest, meanwhile, runs against `src/` via ts-jest. **A green test suite therefore says nothing about the deployed path.** `npm run build` is mandatory before deploying, before testing runtime behaviour, and after every pull that touches `src/`. A stale `dist/` will happily serve the pre-remediation masking code while the tests pass.

## Windows note: `npm run start:http`

`start:http` sets its variables with `cross-env`, so it runs on PowerShell, cmd and POSIX shells. It fixes `PORT=8080`, which Docker Desktop and some proxies also use on Windows. If the listener cannot bind, skip the script and choose a port yourself:

```powershell
$env:MCP_TRANSPORT = "http"
$env:PORT = "18080"
$env:AUTH_TOKEN = "<random secret, at least 32 characters>"
node dist/http.js
```

HTTP mode needs `AUTH_TOKEN` (at least 32 characters) or `ALLOW_UNAUTHENTICATED_HTTP=true`, and an upstream (`FHIR_BASE_URL`, or `FHIR_ALLOW_PUBLIC_DEMO=true`).

## Available Tools

### FHIR Operations

- `fhir.capabilities` — get server capability statement
- `fhir.search` — search resources with filtering and pagination
- `fhir.read` — read a resource by ID
- `fhir.create` — create a resource
- `fhir.update` — update a resource

**Write data flow.** `fhir.create` and `fhir.update` send the resource you supply to the **configured upstream FHIR server** (`FHIR_BASE_URL`), with `FHIR_TOKEN` if set. Masking applies to what comes back, not to what is written. The built-in default upstream is a public demo server (HAPI), so the server refuses to start with `FHIR_BASE_URL` unset unless `FHIR_ALLOW_PUBLIC_DEMO=true`; never send real patient data to it. Writes need the `system/*.write` grant and are refused while audit logging is off.

### Terminology Services

- `terminology.lookup` — look up code properties and display names
- `terminology.expand` — expand ValueSets
- `terminology.translate` — translate codes between systems

## Project Structure

```
packages/
├── mcp-fhir-server/         # Main MCP server
│   ├── src/
│   │   ├── providers/       # FHIR and terminology clients (URL safety, redirect and size limits)
│   │   ├── security/        # identity, PHI classifier/authz, rate limiting, security checks; masking/ (one file per masking pass) and audit/ (record shaping, key and chain, sink); HTTP response headers live next to the listener (src/security-headers.ts)
│   │   ├── tools/           # tool registry, pipeline runner, gate, executors, reply shaping, zod schemas
│   │   ├── types/           # R4 registry and resource policy, PHI types, masking rules, config types
│   │   └── tests/           # jest suites + canary fixtures (run against src/)
│   ├── scripts/             # portable jest launcher, baseline gate, e2e probes
│   └── dist/                # Compiled JS — gitignored, required at runtime
├── examples/
│   ├── http-bridge/         # HTTP REST API bridge for web clients
│   ├── claude-client/
│   └── copilot-integration/

docs/
├── QUICKSTART.md
├── PROMPTS.md
├── SECURITY.md
├── AI_INTEGRATION.md
└── QA-REPORT.md            # test status against test-baseline.json

tests/e2e/                   # standalone e2e script
```

Top-level files in `src/`: `index.ts` (stdio entry), `http.ts` and `http-listener.ts` (HTTP/SSE entry and its request handler), `core.ts` (the shared composition root), `session-registry.ts`, `startup-config.ts` and `version.ts`.

## How a tool call is processed

Both entry points (`index.ts` for stdio, `http.ts` for HTTP/SSE) build the server through one composition root, `src/core.ts` (`createCore`), and differ only in transport and identity binding. Each tool is one record in `src/tools/tool-registry.ts`: name, description, required permission, zod schema, executor and reply hook. `tools/list` is generated from the zod schemas, so the published input schema is the one that is enforced.

`PipelineRunner` (`src/tools/pipeline.ts`) is the only way a tool runs. For each call it:

1. requires a connection id and finds the tool in the registry;
2. resolves the caller's principal, then derives the required permission from the registry record (reads of RESTRICTED types also need `restricted:read`);
3. refuses write tools while audit logging is off;
4. checks body size and depth, parses the arguments once against the tool's schema, and applies the write rules (allow-listed type, `resourceType` equal to the body's);
5. applies rate limiting and the security checks;
6. calls the executor, which receives only validated input and returns upstream data;
7. masks and shapes the reply, then writes the audit record with one trace id per call.

Executors cannot import the gate, the PHI guard or the audit logger, and a structural test enforces that. All R4 type knowledge (allow-list, PHI level, write flag) lives in `src/types/r4-resources.ts` and is read through `src/types/resource-policy.ts` (`levelOf`, `isWritable`, `requiredReadGrant`). The design notes are in `.kiro/specs/mcp-registry-publish-remediation/design.md`.

## PHI protection

### What masking covers

Masking runs only after authorization allows the read. Rules come from three places: the PHI level defaults (`DEFAULT_MASKING_RULES`), a set of global rules applied to every resource type regardless of the per-type `switch`, and per-type rules in `PHIClassifier.getResourceSpecificMaskingRules()`.

Applied to an IDENTIFIABLE resource:

| Element | Treatment |
|---|---|
| `identifier` | replaced with a pseudonym token (`PT_…`) |
| `resource.id` | replaced with a pseudonym token |
| `Reference.reference` | rewritten to `Type/PT_…` |
| `name` | replaced with `***` |
| `birthDate` | removed |
| `telecom`, `address`, `contact`, `communication` | removed |
| `text.div` (narrative) | always removed (there is no scrub policy) |
| `meta.source` | removed |
| `meta.security[].display`, `meta.tag[].display` | removed (`system`+`code` retained deliberately) |
| Attachment `.data` | removed at the declared paths and, structurally, any string `data` at any depth (SampledData excepted); `contentType`, `size`, `hash`, `title`, `creation` retained |
| `contained[]`, `Bundle.entry[].resource` | recursed into and masked as resources in their own right |
| Identifier-shaped objects (`value` with `system`, `use` or `type`), at any depth | rebuilt as a pseudonym token |
| Bare References (`identifier` or `display` without a string `reference`) | `identifier` and `display` removed |
| Free-text elements (`note`, `valueString`, `patientInstruction`, `conclusion`, `summary` and similar) | removed |
| Nested narratives (for example `Composition.section[].text`) | removed |
| A standalone 9-digit run inside any other string, such as a concept `display` | replaced with `[REDACTED-ID]`; technical elements (`code`, `system`, `url`, `id`, `reference`, `version`) are exempt |
| `extension[]` / `modifierExtension[]` | rebuilt from a whitelist — `url` retained, every `value[x]` dropped — including extensions on primitives via the `_field` sibling |

Safe Harbor generalisation (dates reduced to the year, `deceased*` and `multipleBirth*` removed) exists as a masking-engine option, `safeHarbor`, that no environment variable sets; it is off by default, and the output is pseudonymised, not de-identified. A resource is classified by structure, not by type alone: a `NONE`-level type that carries `contained`, `text.div` or attachment data is raised to IDENTIFIABLE.
### Uniform tokenization

`resource.id` and `Reference.reference` are tokenized consistently across Condition, Observation, Encounter, MedicationRequest, Procedure and DiagnosticReport. **The same patient yields the same token everywhere within one process**, so a masked bundle stays internally joinable.

### Pseudonym tokens are per-process — read this before caching them

Tokens are `PT_` + 12 base64url characters, derived as `HMAC-SHA256(sessionKey, value)`. The session key is `crypto.randomBytes(32)`, generated in the `PHIMaskingEngine` constructor. Production constructs the engine with no key argument (in `phi-authorization-engine.ts`), and **nothing persists the key**.

Consequences:

- **Restarting the server changes every token.** The same patient is `PT_aBc…` before a restart and something else after.
- **Cross-session longitudinal linkage is impossible by design.** This is a real unlinkability property, not an accident.
- **Any consumer that caches or stores `PT_` tokens as stable keys will break** at the next restart, silently, by splitting one patient into two. Treat a token as valid only within the response set it arrived in.

`rotateSessionKey()` exists and drops every derived pseudonym when called. There is currently no supported way to supply a stable key from configuration.

## Authentication & Authorization

This section describes what is wired on this branch. There is no OAuth2 or SMART authorization server in this repository; see [What does not exist](#what-does-not-exist) below for the full list.

### What exists

**Caller identity** (`src/security/identity.ts`, lane H). A single service principal is built from environment variables:

| Variable | Meaning |
|---|---|
| `MCP_SERVICE_PRINCIPAL_ID` | Principal id. Absent or empty → no principal → PHI denied. |
| `MCP_SERVICE_PRINCIPAL_SCOPES` | Space-separated scopes from the closed set below. |

Scope spelling follows SMART on FHIR, but **only as a naming convention** so that a future token issuer's `scope` claim maps across without translation. The complete grant table is:

| Scope | Grants |
|---|---|
| `system/*.read` | `patient:read` |
| `system/*.write` | `patient:write` |
| `x-restricted/*.read` | `restricted:read` |

`x-restricted/*.read` is non-standard on purpose: the RESTRICTED tier (Coverage, Claim, ExplanationOfBenefit, Bundle, Binary) has no SMART equivalent, so reaching it requires a scope that cannot be confused with a standard one and never rides along with an ordinary read scope.

Parsing is strict: an unrecognised scope, a malformed id, or an id declared with no scopes is a **startup error**, not a downgrade. `patient/*` and `user/*` scopes are rejected too: a Principal can read every patient the upstream credentials expose, and those prefixes would imply a compartment limit that is not enforced. A configured principal always has `roles: []`. The authorization engine has no grant route of its own (no roles, no per-user PHI level, no wildcard permissions): it recognises only the `patient:read` and `restricted:read` permissions the gate issues, and only decides what to mask. Emergency (break-glass) access does not exist.

**Transport binding:**

- **stdio** — `StaticIdentityProvider` holds the configured principal for the process lifetime.
- **HTTP/SSE** — `RequestScopedIdentityProvider` carries the principal in an `AsyncLocalStorage` entered only after a bearer token has been verified. A tool call arriving by any route that did not go through `runWithPrincipal` gets no identity at all.
- **Default** — `ANONYMOUS_IDENTITY_PROVIDER`, which returns `undefined`. Omitting a provider denies rather than grants.

**HTTP bearer authentication** is a single shared secret: `AUTH_TOKEN`, compared as sha256 digests in constant time (`session-registry.ts`). The HTTP transport **fails closed at startup**: it exits with an error if `AUTH_TOKEN` is unset or empty, or shorter than 32 characters. The only way to run without a token is the explicit opt-in `ALLOW_UNAUTHENTICATED_HTTP=true`, which accepts every request without authentication (it still binds no principal, so PHI stays denied) and prints a warning. A configured token that is too short is rejected even with that flag. The listener binds to `127.0.0.1` by default; set `HOST` to change it. Requests whose `Host` or `Origin` header is not in the allow-list get `403` (see the environment table). One deployment runs as one service identity behind your own gateway. Setting a principal does not authenticate anyone; it only says who a verified caller is.

**One deployment is one service identity.** Every caller that presents the configured token runs as the same Principal (the one named by `MCP_SERVICE_PRINCIPAL_ID`), behind the caller's own gateway; the server does not know which person or application is on the other end. To give separate callers separate identities, list several tokens in `AUTH_TOKEN` (comma separated, each at least 32 characters and distinct) and give `MCP_SERVICE_PRINCIPAL_ID` the same number of distinct ids in the same order (`MCP_SERVICE_PRINCIPAL_SCOPES` is one list for all, or one list per token separated by `;`). Each token then maps to its own Principal. A session can only be used by the token that opened it: a POST to `/mcp` with a different token gets the same `400` as an unknown session. Sessions are capped (`MAX_SESSIONS_TOTAL`, `MAX_SESSIONS_PER_PRINCIPAL`), closed after `SESSION_IDLE_TIMEOUT_MS` without a POST, and the SSE stream carries keep-alive comments. Tokens are compared as `sha256` digests in constant time.

### What does not exist

- No OAuth2 authorization server, no Authorization Code flow, no PKCE, no client credentials grant, no token introspection, no JWKS verification, no per-user tokens, no token expiry.
- `AuthConfig` (`src/types/config.ts`) and `AuthConfigSchema` (`src/tools/schemas.ts`) are orphan type declarations with no implementation behind them.
- No FHIR `AuditEvent` resources are emitted. Audit records are this project's own JSON shape, written with `console.error` (or `console.log` when `AUDIT_SINK=stdout`).
- No machine learning is used anywhere in classification or anomaly detection. Classification is a static resource-type matrix plus regular-expression field-name patterns.

Real token-issuer integration remains Phase 2 work. `identity.ts` defines the seam it plugs into: anything that can verify a caller produces a `User` and hands it to an `IdentityProvider`.

## Audit logging

Records are structured JSON on stderr (stdout is the MCP protocol channel; `AUDIT_SINK=stdout` restores the old behaviour for deployments already scraping it).

Changes on this branch:

- `originalInput` is **no longer written**. It previously carried a sanitized copy of the whole request.
- Metadata passes through a **structural allowlist**, not a keyword denylist, and it is recursive. A key nobody anticipated is dropped rather than published.
- Every catch in the tool layer (the eight tool handlers, the per-entry catch in search, and the shared security gate) logs the error **class** only (`AuditLogger.errorClass`), never `error.message` — a thrown message routinely quotes the resource that broke it. Clients get a fixed message.
- `resourceId` is replaced by `resourceIdHash`, a keyed HMAC-SHA256 (`AH_` prefix). It was previously an unsalted `sha256` truncated to 16 hex and was reversible; see issue 1 below.
- **Denied reads now produce an audit record.** They previously produced none: `fhir-tools` returned as soon as `allowed` was false and never reached `logFhirOperation`, so the single most reviewable event this control produces left no trace.
- Every record carries a per-process `bootId` and a monotonic `seq`, so a gap is visible. With `AUDIT_CHAIN_KEY` set, each record also carries an HMAC chain field.

**`AUDIT_HASH_KEY`** keys `resourceIdHash`. It must decode to at least 32 bytes (hex or base64). Set it if you need hashes to stay comparable across restarts. Unset, a random per-process key is used, which is safe but limits correlation to one process lifetime. A too-short value makes the server exit at startup (with audit enabled); the message names the variable, not the value.

**Audit completeness depends on your log collector.** The server writes to stderr and creates no files. `ENABLE_AUDIT=false` turns audit off with a startup warning, and write tools are refused while it is off. Logs are not tamper-proof; `seq`, `bootId` and the optional chain let a reviewer detect gaps, they do not prevent loss.

## Security issues found by the live audit

A live audit against a real FHIR server (HAPI R4) found four issues beyond the nine remediation lanes. Three are fixed on this branch; the fourth is an open design question. They are recorded here rather than only in an issue tracker because overclaiming is the specific failure mode that produced most of the defects lanes A-I were created to fix.

### 1. `resourceIdHash` was reversible - FIXED

`AuditLogger.hashIdentifier` was `sha256(value)` truncated to 16 hex characters, unsalted and unkeyed, under a docstring claiming it was "not a reversible identifier on its own." That was false for the low-entropy identifier spaces this server handles: a live patient id was recovered from a log line by direct comparison against `sha256(id)`.

The repository already condemned the identical construction - `src/tests/fixtures/canary.ts` defines it as `LEGACY_UNSALTED_SHA256` and describes it as "equivalent to publishing the ID." The audit logger and the canary module disagreed, and the canary module was right.

Now a keyed HMAC-SHA256, matching what `PHIMaskingEngine` already did for pseudonyms, emitting an `AH_`-prefixed token. The false docstring is gone. A regression test asserts the emitted digest is **not** equal to `sha256(id).substring(0,16)`.

### 2. Free text unmasked on several clinical resource types - FIXED

`getResourceSpecificMaskingRules()` had `case` arms for Patient, RelatedPerson, Observation, Encounter, Coverage, Organization, Practitioner, DocumentReference and DiagnosticReport - and no arm at all for Condition, MedicationRequest, Procedure or CarePlan, so their free-text elements survived masking: `note[].text` and `code.text` on Condition, `note[]` and `dosageInstruction[].text` on MedicationRequest, `note[]` and `report[].display` on Procedure, `description` on CarePlan, `presentedForm[].title` and `.url` on DiagnosticReport.

Observation and Encounter were clean, so this was inconsistency between rule sets rather than uniform absence - the guarantee had been written once per resource type, and was therefore missing for every type nobody got to. Clinical notes are exactly where a patient name or ID ends up in practice.

Closed as a class, not a list: `GLOBAL_FREE_TEXT_MASKING_RULES` is applied unconditionally to every resource rather than enumerated per type, so a resource type added later inherits the protection instead of silently missing it.

### 3. `resourceType` log-injection channel - FIXED

`handleRead` copied `args.resourceType` straight into the `SecurityContext`, and on the denial path `auditSecurityDenial` wrote it verbatim into the audit record - twice, as a top-level field and inside metadata. That path runs before validation succeeds and without authentication, so an unauthenticated caller could write chosen text, including forged record boundaries, into the audit stream.

`resourceType` is now deliberately absent from the audit allowlist and passes through `AuditLogger.safeResourceType()`, which emits a placeholder for any value that is not an R4 resource type name.

### 4. Open design question: is a logical `id` a direct identifier?

This one is **not** fixed, and deliberately so.

The classifier currently sets `hasDirectIdentifiers` for an `identifier` key, or an `id` key below the top level, and then upgrades `MINIMAL` to `IDENTIFIABLE`. A bare top-level `id` does not count, so an `Organization` that carries only a logical id classifies as `MINIMAL`. A test records that behaviour and `test-baseline.json` is empty.

The maintainer has not ratified that policy, so the question stays undecided - the decision costs something either way:

- Treating a top-level `id` as non-identifying **reduces protection** compared with the earlier rule.
- Restoring the earlier rule makes `PHILevel.MINIMAL` unreachable in practice, and the `Organization` test would need to expect `identifiable`.

## Resource coverage

Every FHIR R4 (4.0.1) resource type (146) is readable and searchable, each with an explicit PHI level: clinical types IDENTIFIABLE, administrative MINIMAL, conformance and terminology NONE, financial RESTRICTED, with deliberate per-type choices for Person, Binary, Bundle, Provenance, AuditEvent and the other cross-cutting types. Names outside R4 are rejected. `DocumentReference` was previously unreachable and is now served, with attachment data and URLs masked. `fhir.create` and `fhir.update` remain limited to the same 20 types as before. The full table and the reasons are in [docs/SECURITY.md](docs/SECURITY.md#resource-coverage-and-policy); the single source of truth is `packages/mcp-fhir-server/src/types/r4-resources.ts`.

## Testing

```bash
npm run build          # required before any runtime testing — see the build trap

cd packages/mcp-fhir-server
npm test               # jest, via the portable ESM launcher
npm run test:gate      # jest + enforce test-baseline.json in both directions
npm run typecheck
npm run typecheck:tests
npm run lint
```

The quality gate expects zero failing tests, and `packages/mcp-fhir-server/test-baseline.json` lists no known failures. This README quotes no test counts; run `npm run test:gate` for the current result.

`test:gate` still enforces the baseline in **both** directions — an unlisted failure fails CI as a regression, and a listed test that starts passing also fails CI so the entry gets pruned. That is what stops the file from rotting into a blanket suppression.

Additional standalone scripts (not part of the jest suite):

```bash
node test-basic-functionality.js
node manual-qa-test.js
node tests/e2e/test-fhir-mcp.js
npm run test:e2e        # scripts/lane-h-e2e.mjs
npm run test:http       # HTTP transport smoke test (TEST_HTTP_PORT)
```

`test:e2e` and `test:http` talk to a real upstream. Set `FHIR_BASE_URL` (for example the public HAPI R4 server) or `FHIR_ALLOW_PUBLIC_DEMO=true`. `test:http` listens on `TEST_HTTP_PORT` (default 8080, which Docker Desktop can hold) and exits non-zero if the server does not start. The e2e script paces its reads to stay under the rate limiter.

## Configuration

Read by the MCP server (`packages/mcp-fhir-server`):

| Variable | Description | Default |
|---|---|---|
| `FHIR_BASE_URL` | Upstream FHIR server base URL. `fhir.create` and `fhir.update` write here. Must be an `http:` or `https:` URL without embedded credentials. **Unset → the server exits at startup unless `FHIR_ALLOW_PUBLIC_DEMO=true`.** | — |
| `FHIR_ALLOW_PUBLIC_DEMO` | `true` lets the server start against the built-in public demo FHIR server (`https://hapi.fhir.org/baseR4`). Do not send real patient data there. | unset |
| `FHIR_TOKEN` | Bearer token sent to the FHIR server. Startup fails if it is set while `FHIR_BASE_URL` is the built-in default. | — |
| `TERMINOLOGY_BASE_URL` | HL7 terminology service URL | `https://tx.fhir.org/r4` (public) |
| `TERMINOLOGY_TOKEN` | Bearer token sent to the terminology service. Startup fails if it is set while the base URL is the built-in default. | — |
| `ALLOW_INSECURE_UPSTREAM` | `true` permits an `http:` upstream on a non-loopback host. Any other value is false. | unset |
| `AUDIT_HASH_KEY` | Key for `resourceIdHash`: at least 32 bytes, hex or base64. Unset → random per process. Too short → exit at startup (audit enabled). | random per process |
| `AUDIT_CHAIN_KEY` | Optional key (same format) that adds an HMAC chain field to every audit record. | — |
| `PHI_MODE` | `safe` masks PHI (output is pseudonymised). `trusted` disables masking and PHI authorization; see [`PHI_MODE=trusted`](#phi_modetrusted-what-it-disables). Unrecognised values are a startup error. | `safe` |
| `PHI_TRUSTED_MODE_ACK` | Must be exactly `true` when `PHI_MODE=trusted`, otherwise the server exits at startup. Ignored in `safe` mode. | — |
| `ENABLE_AUDIT` | Audit logging; any value other than `"false"` enables it | `true` |
| `MCP_SERVICE_PRINCIPAL_ID` | Caller identity. **Unset → all IDENTIFIABLE reads denied.** | — |
| `MCP_SERVICE_PRINCIPAL_SCOPES` | Space-separated scopes from the table above | — |
| `MCP_TRANSPORT` | `http` selects the HTTP/SSE bridge | stdio |
| `PORT` | HTTP transport port | `8080` |
| `HOST` | HTTP transport bind address. Use `0.0.0.0` only behind a gateway/firewall, and then also set `ALLOWED_HOSTS` | `127.0.0.1` |
| `AUTH_TOKEN` | Bearer secret for HTTP mode (several comma-separated tokens map to distinct Principals), **minimum 32 characters**. Unset, empty or short → the server exits at startup unless `ALLOW_UNAUTHENTICATED_HTTP=true` (a short token is always rejected). | — |
| `ALLOW_UNAUTHENTICATED_HTTP` | `true` lets HTTP mode start with no `AUTH_TOKEN` (open bridge, warning printed). Any other value is false. | unset |
| `MAX_SESSIONS_TOTAL` | Maximum concurrent SSE sessions. Past it `GET /sse` gets `503`. | `100` |
| `MAX_SESSIONS_PER_PRINCIPAL` | Maximum sessions per Principal (per token when none is bound). | `10` |
| `SESSION_IDLE_TIMEOUT_MS` | A session with no POST for this long is closed. | `1800000` |
| `ALLOWED_HOSTS` | Comma-separated extra `Host` header values accepted (an entry without a port matches any port). `localhost`, `127.0.0.1`, `[::1]` and the `HOST` value are always accepted. Others get `403`. | — |
| `ALLOWED_ORIGINS` | Comma-separated browser origins (full `http(s)://host[:port]`, no wildcards) accepted in `Origin` and given CORS headers. A request with any other `Origin` gets `403`; requests without `Origin` are unaffected. | none |
| `AUDIT_SINK` | `stdout` writes audit records to stdout instead of stderr | stderr |
| `NODE_ENV` | Standard | — |

Read by the `packages/examples/http-bridge` example only, **not** by the MCP server: `BRIDGE_AUTH_TOKEN`, `BIND_HOST`, `TRUST_PROXY`, `REQUIRE_HTTPS`, `SECURITY_LOGGING`, `MCP_SERVER_PATH`. (`PORT`, `NODE_ENV` and `ALLOWED_ORIGINS` are read by both.)

### Rate limits

Rate-limiter thresholds are compiled in, not configurable by environment variable. There are five built-in buckets, each with a one-minute window, keyed on the connection id (not the user id):

| Bucket | Limit | Used for |
|---|---|---|
| `default` | 100 / min | Calls that match no other bucket |
| `search` | 50 / min | Search operations |
| `phi_access` | 20 / min | IDENTIFIABLE and RESTRICTED resources, when no `phi_strict` override is registered |
| `write` | 10 / min | `fhir.create` and `fhir.update` |
| `ip_based` | 200 / min | Calls with no user id and a remote address |

Both entry points also register a sixth bucket, `phi_strict`, which replaces `phi_access` for IDENTIFIABLE and RESTRICTED calls: 10 / min in `safe` mode, 20 / min in `trusted`.

A caller who is identified and permitted but over a limit gets the fixed text `Rate limit exceeded, retry later`, with no counters or retry-after value. A caller who is not identified or not permitted always gets `Access denied`, so throttling cannot be used to probe grants. Every other refusal reads `Access denied`, and schema failures read `Invalid arguments`; the audit record carries the specific reason code. These texts are fixed and never echo the tool name or arguments.

### `PHI_MODE=trusted`: what it disables

`safe` (the default) classifies each resource, checks the caller's identity and scopes against the PHI level, and masks the result. The output is **pseudonymised**, not de-identified.

`trusted` turns the PHI authorization engine off. In that mode:

- No per-resource PHI authorization decision is made, so the identity requirement for IDENTIFIABLE and RESTRICTED resources no longer applies.
- No masking runs. Names, identifiers, free text, narrative, attachments and references reach the client exactly as the upstream FHIR server returned them.
- Everything outside the PHI engine still applies: input validation, the tool permission and allow-list checks, rate limiting and audit logging.

Because of that, startup refuses `trusted` unless `PHI_TRUSTED_MODE_ACK=true` is also set. When it is set, the server writes a warning to stderr and one `phi_masking_disabled` audit record at startup. Use `trusted` only where the model and every downstream consumer are authorised to see raw PHI.

## Using with Claude

```json
{
  "mcpServers": {
    "fhir": {
      "command": "node",
      "args": ["path/to/FHIR-MCP/packages/mcp-fhir-server/dist/index.js"],
      "env": {
        "FHIR_BASE_URL": "https://your-fhir-server.com/fhir",
        "TERMINOLOGY_BASE_URL": "https://tx.fhir.org/r4",
        "PHI_MODE": "safe",
        "ENABLE_AUDIT": "true",
        "MCP_SERVICE_PRINCIPAL_ID": "claude-desktop",
        "MCP_SERVICE_PRINCIPAL_SCOPES": "system/*.read"
      }
    }
  }
}
```

Run `npm run build` first — this config points at `dist/`, which is not in the repository.

Omit `MCP_SERVICE_PRINCIPAL_ID` and the server will start and answer `fhir.capabilities` and terminology calls normally, but every Patient read will come back as `Access denied`.

## HTTP Bridge for Web Applications

For browser-based clients that cannot speak MCP directly.

```bash
cd packages/examples/http-bridge
npm run build
```

The bridge exits at startup unless `BRIDGE_AUTH_TOKEN` is set (at least 32 characters; several comma-separated values are allowed). Every route except `/health` needs the bearer token or API key. It binds `127.0.0.1` by default (`BIND_HOST`), allows no cross-origin access unless `ALLOWED_ORIGINS` lists origins, and treats an unset `NODE_ENV` as production.

```powershell
# PowerShell
$env:BRIDGE_AUTH_TOKEN = "<random secret, at least 32 characters>"
$env:PORT = "3001"
$env:FHIR_BASE_URL = "<https URL of your FHIR server>"
$env:PHI_MODE = "safe"
$env:ENABLE_AUDIT = "true"
npm start
```

```bash
# bash
BRIDGE_AUTH_TOKEN="<random secret, at least 32 characters>" PORT=3001 \
  FHIR_BASE_URL="<https URL of your FHIR server>" \
  PHI_MODE="safe" ENABLE_AUDIT="true" npm start
```

The bridge forces `PHI_MODE=safe` and `ENABLE_AUDIT=true` for the server process it spawns, and passes `MCP_SERVICE_PRINCIPAL_*` to it only when the caller is authenticated. Writes through the bridge reach your configured upstream like any other `fhir.create` or `fhir.update`.

Bridge endpoints (all authenticated except `/health`):

- `GET /health` — health check
- `GET /tools` — list available tools
- `POST /fhir/capabilities` | `/fhir/search` | `/fhir/read` | `/fhir/create` | `/fhir/update`
- `POST /terminology/lookup` | `/terminology/expand`

### Docker

`docker-compose.yml` runs the MCP server's own HTTP transport (`dist/http.js`), not the bridge. It needs `AUTH_TOKEN` (at least 32 characters) and publishes the port on the host loopback only, by default `127.0.0.1:3001`:

```bash
AUTH_TOKEN="<random secret, at least 32 characters>" \
FHIR_BASE_URL="<https URL of your FHIR server>" docker compose up --build
```

The compose file passes `FHIR_BASE_URL` through with no default, so with it unset the server exits at startup unless `FHIR_ALLOW_PUBLIC_DEMO=true` (public demo, never real patient data). `TERMINOLOGY_BASE_URL` still falls back to the public terminology server; set it for anything other than a trial. Without a Compose file the image's default command runs the stdio server: `docker run --rm -i <image>`. The MCP server's HTTP transport exposes `/healthz`.

### Active controls

- Baseline HTTP response headers on the MCP HTTP transport (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, frame/referrer policy). HSTS is not sent over plain HTTP.
- Multi-tier rate limiting (five built-in buckets plus `phi_strict`, thresholds compiled in; see [Rate limits](#rate-limits). Verify against your own traffic)
- Argument validation by the tool schemas (zod): one parse per call, size and depth limits checked before parsing, clinical text never rewritten
- PHI-aware authorization, fail-closed without a principal
- Audit logging on every allowed *and* denied read

## Roadmap

- [x] **MVP**: basic FHIR operations and terminology lookup
- [x] **ES Modules**: modern JavaScript module support
- [x] **HTTP Bridge**: web-accessible REST API
- [x] **Docker**: containerized deployment
- [x] **All R4 resource types**: 146 types readable and searchable with per-type PHI levels (writes stay limited to 20 types)
- [x] **One request pipeline**: shared composition root, tool registry, pipeline runner, one validation system (zod), typed denial reasons
- [x] **Test infrastructure**: jest running under ESM, golden corpus, PHI canary harness, enforced failure baseline (lane A)
- [x] **PHI remediation lanes A–I**: fail-closed guard construction, masking rules, masking engine, authorization invariant, log-leak closure, caller identity, uniform tokenization
- [ ] **Security Phase 1**: *not complete.* Three of four audit findings are fixed; one design question (issue 4) is undecided. See [Security issues found by the live audit](#security-issues-found-by-the-live-audit). Previous revisions of this file marked this done; masking was unreachable in production until lane H and three PHI log leaks were open until lane G.
- [ ] **QA**: *not complete.* See [docs/QA-REPORT.md](docs/QA-REPORT.md); run `npm run test:gate` for the current result.
- [ ] **Phase 2**: real OAuth2 / SMART-on-FHIR token verification, advanced policy engine
- [ ] **Phase 3**: delete operations, bulk export, R5 support
- [ ] **Future**: GraphQL support, subscription webhooks

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

If a change makes a listed known issue stale, update this README in the same commit. If a change makes a `test-baseline.json` entry pass, delete that entry in the same commit — `test:gate` will fail otherwise, on purpose.

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgments

- [HL7 FHIR](https://fhir.hl7.org/) for the interoperability standard
- [Model Context Protocol](https://modelcontextprotocol.io/) for the protocol specification
- [HAPI FHIR](https://hapifhir.io/) for the reference implementation
- [HL7 Terminology Services](https://terminology.hl7.org/) for code system management

