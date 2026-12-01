# Design Document

## Overview

This design closes the 83 findings in `.kiro/specs/mcp-registry-publish-review/review-report.md` (baseline commit `33b90a1`) so `@fhir-mcp/server` can be published to npm and the MCP Registry. It is organized as six delivery phases that match the Introduction's stated order in `requirements.md`:

1. **Phase A - Registry manifest, metadata, build** (Requirements 1, 2): add `server.json`, fix `package.json` metadata, make the tarball buildable and clean.
2. **Phase B - PHI and authorization Blockers with tests** (Requirements 3, 4, 9): close B-3 and B-4, the write-tool authorization gap and the masking bypass, with the tests that prove it.
3. **Phase C - Transport, dependency and SDK upgrades** (Requirements 5, 6, 8): harden `http.ts`, upgrade the SDK and `zod`, fix the rate limiter, before the first publish (npm versions are immutable and `server.json` pins the version).
4. **Phase D - Audit integrity and remaining security Mediums/Lows** (Requirement 7): traceable, bounded, non-leaking audit records.
5. **Phase E - CI/release pipeline, docs, providers, bridge/compose** (Requirements 10, 11, 12, 14): the publish pipeline itself and the remaining Medium/Low findings.
6. **Phase F - Traceability and sign-off** (Requirement 15, 13): the traceability table, final evidence re-run, and maintainer confirmations.

Each phase produces independently testable, independently shippable changes. Phases B and C are ordered ahead of D/E because B-3/B-4 are PHI-exposure and authorization-bypass Blockers, and the SDK/transport upgrade in C must land before the first publish since the npm version becomes immutable once published.

Two architectural decisions recur across phases and are called out once here rather than per-finding:

- **One security decision point per request.** Several findings (B-4, M-20, M-24) exist because different tools reach the provider through different code paths with different checks. The design introduces a single `authorizeAndPrepare()` gate that every tool handler calls before any provider call, replacing today's "guard called inconsistently" pattern.
- **Fail closed, not fail open, at every new branch.** Every new validation (URL parsing, scope checks, manifest field checks) raises/exits/denies on an unrecognized or missing value, matching the existing `parsePhiGuardMode` / `parseScopes` convention already in the codebase (`identity.ts`).

A third decision was added after the phases above were largely implemented, from `architecture_selection.md` (Candidate A, staged tool pipeline with one composition root): the single decision point becomes a **pipeline runner** fed by a **tool registry** and a **single resource-policy API**, built once by a **single composition root**. It is described in "Runtime architecture (selected: Candidate A)" under Architecture and delivered by task 16. Task 15 (all FHIR R4 resource types) is recorded under Phase B.

## Architecture

### Current request flow (relevant subset, from the review and source read)

```mermaid
flowchart LR
    subgraph Transport
        STDIO[stdio: index.ts]
        HTTP[http.ts]
    end
    subgraph ToolLayer["Tool Layer (src/tools)"]
        FT[FhirTools]
        TT[TerminologyTools]
    end
    subgraph Security["Security (src/security)"]
        SM[SecurityMiddleware.processRequest]
        IV[InputValidator]
        RL[RateLimiter]
        PG[PhiGuard]
        PC[PHIClassifier]
        PAE[PHIAuthorizationEngine]
        PME[PHIMaskingEngine]
        AL[AuditLogger]
    end
    subgraph Providers
        FP[FhirProvider]
        TP[TerminologyProvider]
    end

    STDIO --> FT
    STDIO --> TT
    HTTP --> FT
    HTTP --> TT
    FT -->|read/search only| SM
    FT -->|create/update: NO authorization call today| FP
    TT -->|capabilities/expand: bypasses SM today| TP
    SM --> IV
    SM --> RL
    SM --> AL
    FT -->|read/search results| PG
    PG --> PC
    PG --> PAE
    PAE --> PME
    PME --> AL
```

### Target request flow

```mermaid
flowchart LR
    subgraph Transport
        STDIO[stdio: index.ts]
        HTTP[http.ts - hardened]
    end
    subgraph ToolLayer["Tool Layer (src/tools)"]
        GATE[authorizeAndPrepare gate]
        FT[FhirTools]
        TT[TerminologyTools]
    end
    subgraph Security["Security (src/security)"]
        SM[SecurityMiddleware.processRequest]
        IV[InputValidator - path/param hardened]
        RL[RateLimiter - connection-keyed]
        PG[PhiGuard - runs for every allowed type incl. NONE]
        PC[PHIClassifier]
        PAE[PHIAuthorizationEngine]
        PME[PHIMaskingEngine]
        AL[AuditLogger - traceId, seq, bootId]
    end
    subgraph Providers
        FP[FhirProvider - redirect/size capped]
        TP[TerminologyProvider - redirect/size capped]
    end

    STDIO -->|connectionId, remoteAddress| GATE
    HTTP -->|connectionId, remoteAddress| GATE
    GATE --> SM
    SM --> IV
    SM --> RL
    SM --> AL
    GATE -->|all 8 tools, every call| FT
    GATE --> TT
    FT --> PG
    TT -->|expand, capabilities| PG
    PG --> PC
    PG --> PAE
    PAE --> PME
    PME --> AL
    FT --> FP
    TT --> TP
```

The key structural change: **every** tool call, not just reads, passes through `SecurityMiddleware.processRequest` behind one gate function, and **every** returned resource, not just IDENTIFIABLE/RESTRICTED ones, passes through `PhiGuard` before leaving the process.

The two diagrams above describe the review baseline and the Phase B/C target. The gate, the listener, the session registry and startup validation are now implemented. The next section describes the structure that task 16 moves them into.

### Runtime architecture (selected: Candidate A, staged tool pipeline with one composition root)

Source: `architecture_selection.md` in this spec directory. It covers the runtime of `@fhir-mcp/server` (Requirements 3 to 7, 9.12 and 12). Requirements 1, 2, 8, 10, 11, 13, 14 and 15 are packaging, pipeline and process work with no component allocation.

**Why Candidate A.** It has the lowest information-flow density (16.4%, against 23.6% for B and 25.0% for C), the smallest largest-state-owner (16.7%, against 25.0% and 41.7%) and no synchronous cycles. The practical gain is that gate, mask and audit become one runner, so the call sites that must repeat that discipline drop from eight handlers to one. Candidate B (today's layout plus an extracted catalog) leaves that discipline to review in eight handlers. Candidate C (hexagonal core with a state store) is the only one that allows out-of-process sessions, rate counters and audit chain, but the product is one deployment with one service identity, so scale-out is not a current goal. Its useful part is kept as an optional follow-up (see "Follow-ups"). The metrics are structural only, and the allocation is a judgement; counts can shift by one or two items.

#### Component table

| Component | Owned state | Responsibility | Where it lives today |
|-----------|-------------|----------------|----------------------|
| TA Transport adapters | session registry | stdio entry, HTTP listener, Host/Origin, headers, token fingerprint | `index.ts`, `http.ts`, `http-listener.ts`, `session-registry.ts` (implemented, shared); the header manager is `security-headers.ts` next to the listener (moved in 16.7; `SecurityMiddleware` no longer owns or imports it) |
| CR Composition root | parsed config, startup flags | one `createCore(config)` used by both entry points; all startup validation | `startup-config.ts` holds validation (implemented). Construction is duplicated in `index.ts` and `http.ts` (target: `createCore`) |
| PL Pipeline | connection and request context | ordered stages, traceId, events to audit | Partly: `authorizeAndPrepare` in `tools/security-gate.ts` covers the pre-execution stages. Masking and audit emission are still in each handler |
| TX Tool executors | none | "call upstream, shape reply" | `tools/fhir-tools.ts`, `tools/terminology-tools.ts` (eight handlers that still also mask and audit) |
| ID Identity and authorization | principal | scopes to permissions; the only authorization decision | `security/identity.ts` plus the gate's permission checks; `PHIAuthorizationEngine` no longer grants (16.1 done): it recognises only `patient:read` and `restricted:read` |
| RP Resource policy | R4 catalog (static) | `levelOf`, `isWritable`, `requiredReadGrant`; the only reader of the matrix | `types/resource-policy.ts` (implemented in 16.1; owns the matrix) over the registry `types/r4-resources.ts` |
| VA Validation | none | one schema set for arguments, search params, equality, body limits | zod schemas in `tools/schemas.ts` plus Joi-based `security/input-validator.ts` (two systems until 16.6) |
| RL Rate limiting | rate counters, suspicion map | scoring, time-limited blocks, bounded maps, typed denial reason | `security/rate-limiter.ts` (bounded, connection-keyed; implemented). Denial text is not yet distinct (16.5) |
| UP Upstream gateway | upstream clients | providers, url-safety, client limits, fixed error classes | `providers/*` (implemented: redirect and size caps, path safety) |
| MK Masking | classifier cache, pseudonym maps | classifier and masking passes; no authorization logic | `security/phi-classifier.ts`, `phi-guard.ts`, and the engine: `phi-masking-engine.ts` is a thin facade over `security/masking/` (one file per pass: `extension-pass`, `structural-passes`, `free-text-pass`, `reference-pass`, `safe-harbor-pass`, `nested-pass`, `id-shaped-pass`, plus `rule-application`, `rule-resolution`, `pseudonym`, `deep-clone`). The pass order is the `MASKING_PASSES` table in `masking/pass-pipeline.ts`, pinned by `masking-pass-order.test.ts` (16.7) |
| AU Audit | seq, bootId, HMAC chain | logger, field allow-lists, chain, key checks | `security/audit-logger.ts` is the `AuditLogger` facade over `security/audit/`: `record-shaping.ts` (allow-lists and `safe*`), `key-chain.ts` (hash key, bootId, seq, chain), `sink.ts` (the only console writer) (16.7) |

#### Information flow

```mermaid
flowchart LR
    TA[TA Transport adapters] --> PL[PL Pipeline]
    TA --> ID[ID Identity]
    TA --> AU[AU Audit]
    CR[CR Composition root] --> TA
    CR --> AU
    PL --> TX[TX Tool executors]
    PL --> ID
    PL --> VA[VA Validation]
    PL --> RL[RL Rate limiting]
    PL --> AU
    TX --> ID
    TX --> RP[RP Resource policy]
    TX --> UP[UP Upstream gateway]
    TX --> MK[MK Masking]
    ID --> RP
    VA --> RP
    MK --> RP
    AU --> RP
```

There are 18 edges, no callbacks and no cycles. RP is a pure-data hub with fan-in 5. PL has fan-out 5. A request flows TA to PL; PL runs the stages in the order below and calls TX only with validated input; TX returns unmasked upstream data to PL; PL masks it through MK and emits the audit record through AU.

#### Tool registry: one record per tool

Each tool is described once. `tools/list`, dispatch and the gate all read this record.

```typescript
interface ToolDefinition<S extends z.ZodTypeAny = z.ZodTypeAny> {
  name: FhirToolName | TerminologyToolName;
  permission: GatePermission;            // 'patient:read' | 'patient:write' | 'restricted:read' | 'none'
  schema: S;                             // zod; the published JSON Schema is generated from it
  executor: (input: z.infer<S>, ctx: ExecutorContext) => Promise<UnmaskedResult>;
}

// The ONLY collection of tools. A new tool is one entry here.
const TOOL_REGISTRY: ReadonlyMap<string, ToolDefinition>;
```

`tools/list` is generated from `schema` (for example with a zod-to-JSON-Schema converter), so the published contract cannot drift from what is enforced. `ExecutorContext` carries the provider handles and `traceId`. It carries no gate, guard, audit logger or raw principal. An unknown name gets the fixed `Unknown tool` reply and an `unknown_tool` denial.

Today the same information is spread across the hand-written `inputSchema` literals in both entry points, the `TOOL_SCHEMAS` map and `WRITE_TOOLS` set in the gate, and the `requiredPermission` each handler passes.

#### Pipeline stage order

The runner executes these stages for every registered tool. Stages 1 to 8 already exist inside `authorizeAndPrepare` and keep their order; task 16.4 adds stages 9 to 11 around the executor.

| # | Stage | Component | Deny reason (audit code) |
|---|-------|-----------|--------------------------|
| 1 | Require `connectionId` | PL | `no_connection_id` |
| 2 | Look up the tool in the registry | PL | `unknown_tool` |
| 3 | Permission is derived from the registry record (`resolvePermission`), never supplied by the caller, so there is no consistency check to fail (task 16.4 removed the `permission_mismatch` code) | PL | n/a |
| 4 | Resolve the principal, before any validation work | ID | `no_principal` |
| 5 | Check the base permission | ID | `permission_denied` |
| 6 | Refuse writes while audit is disabled | PL | `audit_disabled` |
| 7 | One schema parse; only the parsed value goes onward. Write-type equality and `isWritable`. Then the separate `restricted:read` grant through `requiredReadGrant` | VA, RP, ID | `invalid_arguments`, `resource_type_*`, `restricted_permission_denied` |
| 8 | Rate limit and security checks, keyed on `connectionId` | RL | `rate_limited`, `suspicious_activity`, `ip_blocked`, `compliance_violation`, `security_check_failed` |
| 9 | Run the executor with validated input only | TX | upstream error class |
| 10 | Mask the unmasked result through the guard (every type, including NONE) | MK | `phi_denied` |
| 11 | Emit the audit record with the request's one `traceId`, principal id and `connectionId` | AU | n/a |

Stage 5 runs before the schema parse so an unauthorized caller learns nothing about argument validity. Stage 8 runs after stage 5, so the distinct rate-limit reply below reaches only callers the permission stage already admitted.

#### Resource policy: one API

```typescript
// The only module that reads RESOURCE_PHI_MATRIX or R4_RESOURCES for level or write decisions.
levelOf(type: unknown): PHILevel;           // RESTRICTED for any name that is not an R4 type (fail closed)
isWritable(type: unknown): boolean;         // the 20-type write list, unchanged
requiredReadGrant(type: unknown): 'patient:read' | 'restricted:read' | 'none';
```

All three use an own-property check, never `in` or a truthy lookup. `requiredReadGrant` must reproduce today's handler-to-permission mapping exactly; task 16.1 pins that with a characterization test before the lookups are replaced, so the refactor changes no allow or deny outcome.

Placement constraint: `types/r4-resources.ts` cannot import `types/phi-types.ts` (the latter imports the former, and the source comments say so to prevent a cycle). The API therefore either returns the string-literal level and lets callers map it, or the matrix derivation moves into a new policy module that owns `PHILevel` mapping. The design prefers the second option: a policy module that owns the matrix and exports the three functions, with `phi-types.ts` keeping only the enum and rule tables. Task 16.1 chose the second option: `types/resource-policy.ts` owns the matrix and the three functions, `phi-types.ts` imports nothing from the registry, and `requiredReadGrant` returns only `'patient:read' | 'restricted:read'` because no read of any type needs no grant today (the `'none'` member of the sketch is never produced).

Lookups to replace in 16.1 (current state, found by search): the classifier (two sites), the masking engine's default nested-rule resolver, `fhir-tools.ts`, the audit logger's resource-type allow-list, and the gate. `security-headers.ts` also reads `R4_RESOURCES` directly for a level check and moves to `levelOf` in the same task.

#### Composition root

```typescript
function createCore(config: ServerConfig): Core;
interface Core {
  registry: ReadonlyMap<string, ToolDefinition>;
  runner: PipelineRunner;
  auditLogger: AuditLogger;
  startup: StartupConfig;
  // providers, guard, middleware and identity are internal to the core
}
```

`createCore` is the only place that reads environment variables and calls `validateStartup`, so unsafe configuration stops the process before any listener or upstream call. `index.ts` (stdio) and `http.ts` (HTTP) call it and differ only in the transport and in how the principal is bound to a connection. Current state: both files construct the audit logger, `validateStartup`, providers, `PhiGuard`, `SecurityMiddleware`, identity and both tool classes separately, and each defines its own `setupHandlers`, tool list and `Unknown tool` default. The `phi_strict` override already had to be applied in both.

#### Typed denial reasons

```typescript
// src/security/denial-reasons.ts (one module, no imports)
const DENIAL_REASONS = [
  'no_connection_id', 'unknown_tool', 'no_principal', 'permission_denied',
  'restricted_permission_denied', 'audit_disabled',
  'invalid_arguments', 'resource_type_missing', 'resource_type_mismatch', 'resource_type_not_allowed',
  'rate_limited', 'suspicious_activity', 'ip_blocked', 'compliance_violation', 'security_check_failed',
  'phi_denied', 'gate_error'
] as const;
type DenialReason = (typeof DENIAL_REASONS)[number];

const DENIAL_CLASS: Record<DenialReason, DenialClass> = { /* exhaustive: a missing reason does not compile */ };

const CLIENT_MESSAGE: Record<DenialClass, string> = {
  access:     'Access denied',
  invalid:    'Invalid arguments',
  rate_limit: 'Rate limit exceeded, retry later'
};

function clientMessageFor(reason: DenialReason, admitted: boolean): string;
```

Each reason maps to exactly one client message class. `phi_denied` names the guard's denial in stage 10; its text is the fixed `Access denied` and the engine's reason text is never forwarded. `rate_limited` and `suspicious_activity` (the burst heuristic) share the rate-limit text and stay separate codes for the audit record. `ip_blocked` has no retry promise, so it answers `Access denied`. The invalid-argument family keeps `Invalid arguments`; everything else keeps `Access denied`. The audit record keeps the full reason code in every case. The client text never echoes input, a counter, a retry-after value or a key, which preserves the existing fixed-message rule.

Ordering rule: `admitted` is true only once the caller has an identity and has passed the permission stage. A throttle reason for a caller that is not admitted is answered `Access denied`, so throttling cannot be used to probe grants. The rate limiter and the middleware return the typed code (`RateLimitDenialReason` and `DenialReason`), never free text. `permission_mismatch` is not a reason: since task 16.4 the permission comes from the registry record, so the case cannot occur.

Task 16.5 made the gate, the runner and the reply hooks table-driven. A reply hook that withholds a result returns `{ ok: false, denial }` with no text.

#### Design-induced invariants (new structural properties)

These are structural checks over the source and registry, not randomized properties, so they are not numbered with Properties 1 to 18. They are implemented as example-based tests that scan imports or iterate the registry (see Testing Strategy).

| ID | Invariant | Check | Task |
|----|-----------|-------|------|
| S1 | Every registered tool runs through the runner. TX never receives raw arguments, a raw principal or unmasked-by-policy data it could return directly. | Iterate the registry with a spy runner; assert each executor is reached only via the runner. Assert no executor module imports the gate, guard or audit logger. | 16.4 |
| S2 | `RESOURCE_PHI_MATRIX` is imported only by the resource-policy module. | Scan imports under `src` (excluding test files); fail on any other importer. A level lookup elsewhere is a defect. | 16.1 |
| S3 | ID is the only authorization authority. MK decides what to mask, never who may read. | Behavioural test: a principal with only gate-granted permissions behaves identically before and after the engine's role and access-level grants are removed. Scan: no `admin` or `phiAccessLevel` grant in the engine. | 16.1 |
| S4 | The published `tools/list` schemas are generated from the registry's zod schemas. | Every listed tool has a registry entry and vice versa; each published schema accepts the same sample inputs as its zod schema and rejects the same invalid ones. | 16.3 |
| S5 | CR is the only reader of environment variables for runtime configuration. | Scan `src` outside `createCore`, `startup-config.ts` and `http-listener.ts` config parsing for `process.env`. | 16.2 |

#### Requirement allocation

| Requirement item | Component(s) |
|------------------|--------------|
| R3 gate order and permission | PL, ID |
| R3 write-type rules | VA, RP |
| R3 path and query safety | UP, VA |
| R3 search and body validation | VA |
| R3 scopes and emergency removal | ID |
| R4 masking on every path | PL, MK |
| R4 structure-aware masking | MK |
| R4 terminology and capabilities correctness | TX |
| R4 search reply metadata | TX, ID |
| R4 trusted-mode controls | CR, AU |
| R5 listener fail-closed | TA, CR |
| R5 Host/Origin/headers/malformed requests | TA |
| R5 session ownership and token principal | TA, ID |
| R6 rate limit and scoring | RL |
| R6, R4.12 bounded state | RL, MK, TA |
| R7 audit correlation | PL, AU |
| R7 audit field safety | AU |
| R7 audit integrity | AU |
| R7 diagnostics only via audit | AU, CR |
| R9.12 schema-inferred typing | VA, TX |
| R12 upstream client limits | UP |
| R12 upstream config validation | CR |

#### Current state versus target state

| Area | Implemented now | Changed by task 16 |
|------|-----------------|--------------------|
| Gate (`authorizeAndPrepare`) | Yes: connection id, identity, permission, one schema parse, write-type rules, restricted grant, rate limit and security checks, traceId | Becomes stages 1 to 8 of the runner (16.4); reads the registry (16.3) |
| Masking and audit emission | In each handler | Moved into the runner, stages 10 and 11 (16.4) |
| HTTP listener, session registry, startup validation, URL safety, redirect and size caps | Yes, shared by both entry points | Unchanged; header manager moves into TA (16.7) |
| R4 registry (146 types, write flag) | Yes (task 15) | Wrapped by the resource-policy API (16.1) |
| Level lookups | Several independent sites | One API (16.1) |
| Authorization authorities | Gate, plus the authorization engine's own grants | Gate only (16.1) |
| Composition | Two copies | `createCore` (16.2) |
| Tool contract | Hand-written JSON Schema next to zod | Generated from zod (16.3) |
| Validation | zod in the gate, Joi-based `InputValidator` behind the middleware | zod only; `joi` removed (16.6) |
| Denial text | `Access denied` for rate limits too | Distinct rate-limit message (16.5) |
| Large modules | `phi-masking-engine.ts` and `audit-logger.ts` are single large files; `security-middleware.ts` also carries header and stats concerns | Split into named pass files and audit parts; headers moved to the transport (16.7, done) |
| Emergency code | `isEmergencyAccess` on `SecurityContext` and the `emergency` rate bucket remain; nothing sets them | Removed (16.8) |
| HTTP transport | Deprecated SSE transport | Unchanged by 16; localized to TA for a later move |

#### Migration plan (task 16)

Each step keeps the full test suite green and can ship alone. Steps 16.1 to 16.3 give most of the risk reduction for the least change.

| Task | Change | Findings | Verification | Risk |
|------|--------|----------|--------------|------|
| 16.1 | Resource-policy API; replace the lookups; remove the engine's second authorization authority | F3, F4 | S2 and S3; characterization test of `requiredReadGrant`; existing classifier and golden tests unchanged | Low |
| 16.2 | `createCore(config)`; delete duplicate `setupHandlers`, tool lists and `phi_strict` wiring | F1 | S5; loopback and startup tests unchanged | Medium (touches both entry points) |
| 16.3 | Tool registry; `tools/list` generated from zod; fixed `Unknown tool` kept | F2, F6 | S4 | Medium (published contract) |
| 16.4 | Pipeline runner; executors only call upstream and shape the reply | F2 | S1; audit correlation property (Property 14) and the response-path suite green | Higher (largest change) |
| 16.5 | Typed denial reasons with a distinct rate-limit message | F10 | Updated e2e expectations, tests and docs | Low |
| 16.6 | Fold search-param, body-limit, element and type-equality rules into zod; remove the Joi path and `joi` | F5 | Properties 3 and 5 and the write-authorization matrix green; `npm audit` for the production tree | Medium |
| 16.7 | Split the large modules; move the header manager into the transport | F7, F8 | No behaviour change: golden corpus, property tests, coverage thresholds unchanged | Low (mechanical) |
| 16.8 | Remove dead emergency code, update docs and `traceability.md` | F9 | Tests and docs references removed | Low |
| 16.9 | Optional `StateStore` | n/a | See Follow-ups | Optional |

Ordering rationale: 16.1 is independent and removes the most dangerous duplication. 16.3 precedes 16.4 so the runner reads the registry. 16.6 follows 16.3 so the zod schemas are the single source before the Joi rules are removed. 16.5 follows 16.4 because the runner is where the denial class is chosen.

#### Follow-ups (not required for publication)

- **StateStore (task 16.9, optional).** A `StateStore` interface for sessions, rate counters and the audit chain head, with the in-memory implementation as the default and the only one shipped. This is Candidate C's useful part. It costs little once 16.2 to 16.4 are done, and is worth doing only if multi-instance HTTP or restart survival becomes a goal. It is not a publish blocker and is recorded here so the in-memory classes keep narrow interfaces.
- **Streamable HTTP.** The HTTP transport still uses the SDK's SSE server transport, a recorded deviation (F11). The move to Streamable HTTP lands inside TA only: the listener, session registry and token authentication keep their contracts, and no other component changes. It is independent of task 16.

## Components and Interfaces

### Phase A: Manifest and package metadata

**New file: `server.json`** (repository root). Shape driven by Requirement 1 and the MCP Registry quickstart/package-types docs cited in the review (`B-1`, `B-2`):

```json
{
  "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
  "name": "io.github.<github-org-or-user>/fhir-mcp",
  "description": "FHIR MCP server with PHI-aware masking and audit logging.",
  "version": "1.0.0",
  "repository": {
    "url": "https://github.com/<github-org-or-user>/fhir-mcp",
    "source": "github"
  },
  "packages": [
    {
      "registryType": "npm",
      "identifier": "@fhir-mcp/server",
      "version": "1.0.0",
      "transport": { "type": "stdio" },
      "environmentVariables": [
        { "name": "FHIR_BASE_URL", "isRequired": true, "description": "..." },
        { "name": "FHIR_TOKEN", "isSecret": true, "description": "..." },
        { "name": "TERMINOLOGY_TOKEN", "isSecret": true, "description": "..." },
        { "name": "AUDIT_HASH_KEY", "isSecret": true, "description": "Minimum 32 bytes, hex or base64. Random per-process default." },
        { "name": "AUTH_TOKEN", "isSecret": true, "description": "HTTP transport bearer token. Required unless ALLOW_UNAUTHENTICATED_HTTP=true." },
        { "name": "TERMINOLOGY_BASE_URL", "description": "..." },
        { "name": "PHI_MODE", "description": "safe (default) masks PHI; trusted disables masking and requires a second acknowledgement variable." },
        { "name": "ENABLE_AUDIT", "description": "..." },
        { "name": "MCP_SERVICE_PRINCIPAL_ID", "description": "..." },
        { "name": "MCP_SERVICE_PRINCIPAL_SCOPES", "description": "..." },
        { "name": "AUDIT_SINK", "description": "..." }
      ]
    }
  ]
}
```

The `name` and `version` are placeholders for the maintainer's confirmed GitHub namespace (Requirement 13, AC 2) and are generated from `packages/mcp-fhir-server/package.json` `version` at manifest-authoring time, not hand-maintained in two places — a small script (`scripts/sync-manifest-version.mjs`) reads `package.json` and writes `server.json`'s two `version` fields, run as a pre-publish check (ties into Requirement 10 AC 7).

**`packages/mcp-fhir-server/package.json` additions** (Requirement 1 AC 4, 6, 9; Requirement 2 AC 1, 3-7):

```json
{
  "mcpName": "io.github.<github-org-or-user>/fhir-mcp",
  "license": "MIT",
  "repository": { "type": "git", "url": "git+https://github.com/<org>/fhir-mcp.git", "directory": "packages/mcp-fhir-server" },
  "publishConfig": { "access": "public", "registry": "https://registry.npmjs.org/" },
  "keywords": ["fhir", "mcp", "healthcare", "hl7", "model-context-protocol"],
  "engines": { "node": ">=20" },
  "scripts": {
    "prepublishOnly": "npm run build",
    "start:http": "cross-env MCP_TRANSPORT=http PORT=8080 node dist/http.js"
  }
}
```

`cross-env` is added as an exact-pinned devDependency (Requirement 2 AC 6). `eventsource` and `node-fetch` move from a runtime `npm install` inside `test-http-integration.js` to pinned devDependencies (AC 7).

**Build config**: a new `tsconfig.build.json` extending `tsconfig.json`, excluding `src/tests/**` and `src/test-http-integration.js`, with `removeComments: true` (Requirement 2 AC 3, 5). `package.json` `files` becomes:

```json
"files": ["dist/**/*", "!dist/tests/**", "!dist/**/*.map", "README.md", "LICENSE"]
```

`*.d.ts` is kept only if library use is intended (AC 4 is a WHERE clause); the design default is to keep `.d.ts` (no consumer imports today, but it costs little and the existing `declaration: true` is left as-is) and drop `.map` files, since maps point at unshipped `src`.

A package-local `README.md` and a copied `LICENSE` are added under `packages/mcp-fhir-server/` (Requirement 1 AC 8, 10).

### Phase B: Tool-layer authorization gate and masking coverage

#### `authorizeAndPrepare()` — the single security decision point

This is new code in `src/tools/security-gate.ts`, used by both `FhirTools` and `TerminologyTools`, replacing the inconsistent per-handler calls to `SecurityMiddleware.processRequest` (B-4, M-20, M-24).

```typescript
export interface GateRequest {
  toolName: FhirToolName | TerminologyToolName;
  resourceType?: string;           // top-level, pre-validation
  bodyResourceType?: string;       // args.resource.resourceType, for write tools
  requiredPermission: 'patient:read' | 'patient:write' | 'restricted:read' | 'none';
  connectionId: string;            // from transport, never invented per-call
  remoteAddress?: string;
  rawArgs: unknown;
}

export interface GateDecision {
  allowed: boolean;
  reason?: string;                 // safe-to-audit reason code, not a message
  traceId: string;                 // minted once per request, threaded through
  principal?: ServicePrincipal;
  validatedInput?: unknown;        // the ONLY input passed onward; replaces args
}

export async function authorizeAndPrepare(req: GateRequest): Promise<GateDecision>;
```

Internal order (Requirement 3 AC 1, 2, 8, 12; Requirement 6 AC 1-2):

1. Require `connectionId`; reject with `allowed: false, reason: 'no_connection_id'` if absent (Requirement 3 AC 1 is about Write_Tools; this check is broadened to all tools per AC 8 and 6.2).
2. Resolve the `Principal` via `IdentityProvider` *before* validation/sanitization runs (Requirement 3 AC 12 — identity check moves ahead of the expensive sanitizer).
3. For `requiredPermission !== 'none'`, deny if the principal has no matching permission in `principal.permissions` — this is the new check that B-4 says is entirely missing today.
4. For write tools, additionally require that `bodyResourceType === resourceType` and that `resourceType` passes the existing 20-type allow-list *before* calling the provider (Requirement 3 AC 3-4) — today the body's `resourceType` is silently overwritten by the top-level value with no equality check.
5. For `requiredPermission === 'restricted:read'`, require the `restricted:read` permission as a *separate* grant on top of the base permission (Requirement 3 AC 2).
6. Run `SecurityMiddleware.processRequest` (rate limiting, Joi validation, headers, compliance/PHI checks) using `connectionId` as the rate-limit/session key instead of a per-call `Date.now()` string (Requirement 6 AC 1; replaces the `'create-' + Date.now()` pattern the create and update handlers in `fhir-tools.ts` used before the gate).
7. Mint one `traceId` (`AuditLogger`'s existing `generateTraceId` logic, lifted to be callable once per request and threaded through) and return it in the decision so every subsequent audit call for this request reuses it (Requirement 7 AC 1).

Every one of the eight tool handlers is rewritten to call `authorizeAndPrepare()` first and use only `decision.validatedInput` (never the raw `args`) for the provider call (Requirement 3 AC 8). `fhir.capabilities`, `terminology.lookup`, `terminology.translate`, `terminology.expand` pass `requiredPermission: 'none'` but still go through the gate, so rate limiting and audit apply uniformly (closing M-20).

#### Resource-type coverage: all FHIR R4 types (task 15, implemented)

This records a user-requested extension made after the first version of this design. Earlier text in this document that says "20-type allow-list" now applies to **writes only**; reads and searches accept every concrete R4 type.

- **One source of truth.** `types/r4-resources.ts` holds `R4_RESOURCES`, a frozen map from type name to `{ category, phiLevel, reason?, writable }`. `RESOURCE_PHI_MATRIX` in `types/phi-types.ts` is derived from it, and `InputValidator.isValidResourceType` and `isWritableResourceType` read it. A type cannot be served without a level, or classified without being servable.
- **146 types.** That is every code in the normative R4 resource-type code system except the two abstract bases `Resource` and `DomainResource`, which can never be the `resourceType` of an instance. The spec's own list has 148 codes, so the figure 145 quoted in the task text is off by one. A unit test pins the list against an independent copy of the official names.
- **Categories and default levels.**

  | Category | Types | Default PHI level |
  |----------|-------|-------------------|
  | clinical | 53 | IDENTIFIABLE |
  | administrative | 36 | MINIMAL |
  | financial | 16 | RESTRICTED |
  | conformance | 31 | NONE |
  | infrastructure | 10 | explicit per type, no default |

- **Deviations are explicit.** A type departs from its category default only through an `OVERRIDES` entry that carries a one-line reason, and a unit test enforces the reason. The ten infrastructure types (for example `Bundle`, `Binary`, `Parameters`, `AuditEvent`, `Subscription`) are each a deliberate choice, mostly RESTRICTED because their content cannot be classified or masked reliably. `Media` is the only type whose level changed against the previous 49-entry matrix (RESTRICTED to IDENTIFIABLE).
- **Fail closed outside R4.** A name that is not in the registry is not served, and classifies RESTRICTED at every lookup. Lookups use own-property checks, and the matrix is null-prototype and frozen, so names such as `constructor` or `__proto__` cannot reach an inherited value.
- **Writes are not widened.** `fhir.create` and `fhir.update` stay limited to the same 20 types as before (`writable` is true for exactly those). The set already includes three financial (RESTRICTED) types and four conformance types; narrowing it is a separate decision recorded in `docs/SECURITY.md`, not made silently here. Property 3 therefore keeps its meaning.
- **Masking and tests.** The NONE-level and structure-aware masking rules from the next subsection apply to every category. Task 15.2 adds per-category golden cases and a paced live read sweep over all types.

The resource-policy API in the runtime architecture (`levelOf`, `isWritable`, `requiredReadGrant`) is a thin, single-reader layer over this registry; it does not change any level.

#### Provider-side path/parameter hardening (B-4, M-26, M-23)

`FhirProvider` and `TerminologyProvider` gain a shared helper:

```typescript
// src/providers/url-safety.ts
export function assertSafeResourceType(value: string): string;       // ^[A-Z][A-Za-z]{1,63}$
export function assertSafeResourceId(value: string): string;         // existing id pattern, reused
export function buildResourcePath(resourceType: string, id?: string): string; // encodeURIComponent per segment
export function assertSafeIfMatch(value: string): string;            // ^[A-Za-z0-9\-_.]{1,64}$
```

`fhir-provider.ts`'s `create`/`update`/`read` call `buildResourcePath` instead of string concatenation, and `assertSafeIfMatch` validates `ifMatchVersionId` before it becomes an `If-Match` header value (M-26). `elements` is encoded through `URLSearchParams` and each entry validated with the existing (currently test-only) `isValidElementParam`, reused for both search and read (M-23, M-26).

`InputValidator.validateSearchParams` (today dead code outside tests) becomes the production path for `fhir.search`'s `params`: key allow-list by identifier pattern, bounded values, `_count` capped at 1000, `_include`/`_revinclude`/`_has`/`_filter` rejected unless `allowAdvancedSearchParams` is explicitly set (Requirement 3 AC 9-10, 14). The SQL-style deny-list is removed from this path since it has no bearing on a FHIR REST backend (AC 14).

#### Masking coverage for NONE-level types and `terminology.expand` (B-3, H-7)

`PhiGuard`'s internal dispatch changes from "skip the engine when level is NONE" to "always run the structural masking passes; the authorization engine decides what those passes remove":

```typescript
// phi-guard.ts — behavior change, same public signature
async authorizeAndMaskResource(resource: unknown, user?: User): Promise<GuardResult> {
  const level = this.classifier.classify(resource, user); // may upgrade NONE -> IDENTIFIABLE
  const decision = this.authorizationEngine.decide(level, user);
  if (decision.kind === 'deny') return { allowed: false, ... };
  const masked = this.maskingEngine.mask(resource, decision.rules); // now runs for NONE too, using global rules
  return { allowed: true, resource: masked, ... };
}
```

`PHIClassifier.determineFinalPHILevel` gains a structural-content check applied regardless of the type-level default: a resource is raised to `IDENTIFIABLE` when it has a `contained` array, a `text.div`, or any attachment-shaped object with a `data` field (Requirement 4 AC 2). This directly targets the B-3 probe cases (`Library`, `ValueSet`, `Measure`, `PlanDefinition` carrying a contained patient).

`terminology-tools.ts`'s `handleExpand` stops returning `JSON.stringify(expansion, null, 2)` wholesale and instead builds a fixed projection:

```typescript
interface ExpandProjection {
  url?: string;
  version?: string;
  total: number;                 // see M-29: 0 when contains is absent, never throws
  contains: Array<{ system?: string; code?: string; display?: string }>;
}
```

This closes B-3's `terminology.expand` path without needing the full masking engine on a `ValueSet` expansion shape (the review's suggested fix offers either option; projection is simpler and matches the existing pattern for `fhir.capabilities`).

`PHIMaskingEngine` gains three structural passes (H-7), applied at any depth outside a `Coding`:

1. **Identifier-shaped object pass**: any object with `value` plus one of `system`, `use`, `type` is masked by the existing identifier rule, regardless of the field name it's nested under (closes `groupIdentifier`, `requisition`, nested `Identifier`-typed elements).
2. **Bare-reference pass**: a `Reference`-shaped object (has `reference` as a key name, FHIR convention) that lacks a string `reference` value but has `identifier` or `display` has both stripped (closes `requester.identifier`, `basedOn[].identifier`).
3. **Expanded free-text set**: `FREE_TEXT_ELEMENTS` grows from `{text, description, title, comment}` to also include `value[x]` string variants, `patientInstruction`, `conclusion`, `summary`, `notes` (closes `valueString`, `patientInstruction`).

`PHI_MODE=trusted` (H-8) changes from a silent bypass to: (a) a stderr startup warning plus one audit record tagged `phi_masking_disabled` written at startup, (b) a required second variable `PHI_TRUSTED_MODE_ACK=true` without which startup exits with an error, and (c) explicit documentation of exactly what the mode disables in `README.md` and `docs/SECURITY.md` (Requirement 4 AC 8-10).

### Phase C: HTTP transport, SDK, and rate limiter

#### HTTP transport hardening (`http.ts`)

```typescript
interface HttpTransportConfig {
  authToken?: string;                 // required unless allowUnauthenticatedHttp
  allowUnauthenticatedHttp: boolean;  // from ALLOW_UNAUTHENTICATED_HTTP
  minAuthTokenLength: number;         // documented minimum, startup-checked
  host: string;                       // default '127.0.0.1', from HOST
  allowedHosts: readonly string[];    // Host header allow-list
  allowedOrigins: readonly string[];  // Origin header allow-list
  maxSessionsTotal: number;
  maxSessionsPerPrincipal: number;
  sessionIdleTimeoutMs: number;
}
```

Startup sequence changes to fail closed (Requirement 5 AC 1-2): missing/empty `AUTH_TOKEN` without `ALLOW_UNAUTHENTICATED_HTTP=true`, or an `AUTH_TOKEN` shorter than `minAuthTokenLength`, both exit the process with a clear stderr message before `listen()` is called — mirroring the existing `parsePhiGuardMode` fail-closed convention.

The request listener is restructured so the entire handler body for every route is inside one `try`/`catch` (H-2 AC 6-10):

```typescript
createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://localhost'); // fixed base, never the Host header
    if (!isAllowedHost(req.headers.host) || !isAllowedOrigin(req.headers.origin)) {
      res.writeHead(403).end(); return;
    }
    // ... existing routing, with nosniff + no-store headers added to every response
  } catch (error) {
    res.writeHead(400, { 'Content-Type': 'text/plain' }).end('Bad Request');
    auditLogger.log({ operation: 'http.request', error: AuditLogger.errorClass(error), ... });
  }
});
process.on('unhandledRejection', (reason) => {
  auditLogger.log({ operation: 'http.unhandled_rejection', error: AuditLogger.errorClass(reason) });
});
```

Session bookkeeping gains caps and ownership (M-30): a `SessionRegistry` tracks `{ sessionId, principalOrTokenFingerprint, createdAt, lastSeenAt }`; `GET /sse` is refused past `maxSessionsTotal` or `maxSessionsPerPrincipal`; `POST /mcp?sessionId=...` is refused unless the caller's token fingerprint (constant-time `sha256` comparison, closing the length-leak in `tokenMatches`) matches the session's owner; idle sessions past `sessionIdleTimeoutMs` are closed and periodic SSE keep-alive comments are sent.

Security headers (M-25) are corrected and actually sent: `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` (or `no-cache` only on the SSE stream) on every response; `X-Healthcare-Compliant` and `X-PHI-Protection` are removed (self-attesting, not a real control); `X-XSS-Protection` is omitted; CORS is emitted only for a configured allow-list with no `*` default; HSTS `preload` is never sent over plain HTTP.

#### SDK and dependency upgrade (H-5, H-6, L-4)

`@modelcontextprotocol/sdk` moves from `^0.5.0` to an exact pinned current 1.x version (per the repo's "exact or pinned versions" convention). This is an isolated, reviewed change: `index.ts` and `http.ts` are adapted to the 1.x server/transport constructors, and the HTTP transport specifically moves to the SDK's current transport, which carries host/origin validation out of the box (Requirement 8 AC 1-2) — this is complementary to, not a replacement for, the explicit allow-list checks above (the SDK protects against rebinding; the allow-list is this project's own policy). `zod` is upgraded in the same change (AC 4) since the SDK's zod peer dependency moves together. `npm audit fix` is run as its own reviewed lockfile commit (AC 3), and `npm audit --omit=dev --audit-level=high` must exit 0 before this phase is considered done (AC 5). Dev-only advisories (`@typescript-eslint`, `handlebars` via Jest) are explicitly deferred, not blocking (AC 6; L-4).

#### Rate limiter and session identity (M-18, M-22, L-15)

```typescript
// rate-limiter.ts additions
interface RateLimitKey {
  connectionId: string;     // replaces userId || ('<op>-' + Date.now())
  bucket: RateLimitBucketName;
}
```

`checkRateLimit` and `recordAbuseAttempt` take `connectionId` (supplied by the new `authorizeAndPrepare()` gate, sourced from the transport — the SSE session id or stdio connection handle) instead of inventing a session string per call. Both `requestCounts` and `suspiciousActivity` maps become bounded LRUs with a max entry count and are evicted by `lastActivity` age alone (not score), and the module-level `setInterval` cleanup timer calls `.unref()` (Requirement 6 AC 3). The suspicion score decays by elapsed time *when read*, not only on new calls (`score = max(0, storedScore - decayPerMinute * minutesElapsed)`), and the burst heuristic keys per-`connectionId` rather than per shared principal, so one HTTP principal issuing parallel calls does not lock out every other caller of that principal (AC 4-6). The unused `phi_strict` bucket is either wired into `selectConfig`'s bucket-selection switch or deleted (AC 7); `SecurityMiddleware.reset()` is fixed to clear both maps (AC 8); `emergencyBypass`/`handleEmergencyBypass` are deleted since nothing in the published tool set can reach them and L-14 independently pins `allowEmergencyAccess: false` (AC 9).

### Phase D: Audit logger integrity

```typescript
// audit-logger.ts — new/changed shapes
interface AuditEvent {
  timestamp: string;
  traceId: string;          // now request-scoped, passed in, not re-minted per call
  seq: number;              // monotonic within process
  bootId: string;           // random, minted once at process start
  operation: string;        // now pattern-constrained, see below
  userId?: string;          // NEW on logFhirOperation/logTerminologyOperation
  sessionId?: string;       // NEW on same
  resourceType?: string;
  resourceId?: string;      // hashed, as today
  success: boolean;
  error?: string;           // now pattern-constrained, see below
  metadata?: Record<string, unknown>;
  hmacChain?: string;       // present only when an HMAC chain key is configured
}
```

Key behavioral changes (Requirement 7):

- `logFhirOperation(operation, resourceType, resourceId, success, errorClassOrUndefined, { traceId, userId, sessionId })` — signature grows an options object carrying the three correlation fields (AC 2); every call site in `fhir-tools.ts`/`terminology-tools.ts` is updated to pass the `traceId`/`principal.id`/`connectionId` obtained from `authorizeAndPrepare()` (AC 1, 3).
- `log()` validates `operation` against `^[a-z_]+(\.[a-z_]+)*$` (max 64 chars) and replaces any non-matching value with the literal `(unknown_tool)` (AC 10) — this specifically closes the caller-controlled-tool-name-to-audit-field path (M-14); the `Unknown tool: ${name}` thrown message is replaced with a fixed `Unknown tool` message that does not echo `name` (same AC).
- `log()` validates `error` against `^[A-Za-z][A-Za-z0-9_.:-]{0,63}$`; call sites that currently pass `error.message` are changed to pass `AuditLogger.errorClass(error)` at all ten sites identified in M-13 (AC 8-9), and each corresponding tool handler returns a fixed client-facing message (error class or HTTP status only, never the raw message).
- `userId`/`sessionId` pass through the existing `boundString` truncation (AC 11).
- `resolveAuditHashKey()` is called eagerly from the `AuditLogger` constructor when audit is enabled, so a bad `AUDIT_HASH_KEY` (under 32 bytes) is a startup error rather than a lazily-discovered one at the first PHI read (AC 5-6).
- `seq` (monotonic per-process counter) and `bootId` (random per-process UUID) are added to every record (AC 14); an optional HMAC chain field is added when a chain key is configured (AC 15).
- When `ENABLE_AUDIT=false`, a stderr startup warning is printed once, and `authorizeAndPrepare()` additionally refuses all `Write_Tools` while audit is disabled — extending the existing "IDENTIFIABLE/RESTRICTED reads denied" fail-closed rule to writes (AC 16).
- `rate-limiter.ts`'s `recordAbuseAttempt`/`emergencyBypass` (if retained) and `security-middleware.ts`'s off-hours/bulk-access checks route through `AuditLogger.log` with allow-listed keys instead of raw `console.warn` (AC 18); a structural lint/test rule flags any `console.*` call outside `audit-logger.ts` and the startup banner (AC 19).
- `AUDIT_SAFE_KEYS` for terminology events drops `filter`/raw `url`/`code`/`system` in favor of `hasFilter`/`filterLength`, and constrains `url`/`system`/`code` to a bounded pattern before logging at all (AC 20).
- `security-middleware.ts`'s `checkRecentPHIRequests` stub either becomes a bounded per-principal counter or is deleted (AC 21); allowed-but-flagged events are recorded with `success: true` plus a `flag` field rather than `success: false` (AC 22), and off-hours comparisons use UTC or a configured timezone.
- The source comment in `audit-logger.ts` carrying a real-looking 9-digit value and its hash prefix is replaced with the existing synthetic Canary constant (AC 12); same for `docs/SECURITY.md` and `scripts/lane-h-e2e.mjs`. **No 9-digit value or personal identifier is reproduced in this design document itself.**

### Phase E: CI/release pipeline, providers, bridge, compose, docs

#### Release pipeline (`.github/workflows/release.yml`) — new shape

```yaml
name: Release
on:
  push:
    tags: ['v*']
permissions:
  contents: read
concurrency:
  group: release
  cancel-in-progress: false
jobs:
  verify:
    permissions: { contents: read }
    steps:
      - uses: actions/checkout@<pinned-sha>
      - run: |
          TAG_VERSION="${GITHUB_REF_NAME#v}"
          PKG_VERSION=$(node -p "require('./packages/mcp-fhir-server/package.json').version")
          [ "$TAG_VERSION" = "$PKG_VERSION" ] || exit 1
      - run: git merge-base --is-ancestor "$GITHUB_SHA" origin/main
      - run: npm ci && npm run typecheck && npm run typecheck:tests && npm run build && npm run lint && npm run test:gate
  publish:
    needs: verify
    environment: mcp-registry-publish
    permissions: { contents: write, id-token: write }
    steps:
      - run: npm publish -w @fhir-mcp/server --access public --provenance
        env: { NODE_AUTH_TOKEN: "${{ secrets.NPM_TOKEN }}" }
      - run: npx -y @modelcontextprotocol/mcp-publisher@<pinned-version> validate
      - run: npx -y @modelcontextprotocol/mcp-publisher@<pinned-version> login github-oidc
      - run: npx -y @modelcontextprotocol/mcp-publisher@<pinned-version> publish
      - uses: softprops/action-gh-release@<pinned-sha>
```

This replaces the archived `actions/create-release@v1` and deprecated `actions/upload-artifact@v3`, adds the tag/version/ancestor checks (M-34), protected environment and `id-token: write` scoped to the publish job only (H-14, M-35), tag validated via `env:` against `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$` before use (M-35), and drops the network-dependent smoke script from the gating path (H-15, L-24) — `test-basic-functionality.js` is either deleted from the release path or moved to a scheduled workflow.

`.github/workflows/ci.yml` gains a pull-request dry-run job: `npm pack --dry-run -w @fhir-mcp/server` asserting `dist/index.js` is listed and no `dist/tests/` entry exists, plus `mcp-publisher validate`, plus `npm audit --omit=dev --audit-level=high` (Requirement 10 AC 6, 15).

`CHANGELOG.md` gains a dated `[1.0.0]` section with the `[Unreleased]` notes moved under it (Requirement 11 AC 2), and the release-notes extraction step is hardened (random `$GITHUB_OUTPUT` delimiter or `body_path`, non-empty check) (Requirement 10 AC 14).

#### Providers (`fhir-provider.ts`, `terminology-provider.ts`)

```typescript
axios.create({
  baseURL, headers, timeout: 30_000,
  maxRedirects: 0,                 // was: default (follows cross-host redirects)
  maxContentLength: 5 * 1024 * 1024,
  maxBodyLength: 5 * 1024 * 1024,
});
```

(Requirement 12 AC 1-2.) Startup validation of `FHIR_BASE_URL`/`TERMINOLOGY_BASE_URL` (AC 3-7): parsed with `new URL()`; missing base URL without `FHIR_ALLOW_PUBLIC_DEMO=true` exits; a token paired with the unmodified default URL exits; `http:` on a non-loopback host without `ALLOW_INSECURE_UPSTREAM=true` exits; embedded userinfo in the URL exits; the startup banner prints `url.origin + url.pathname` only, never the full URL (which could carry credentials). `terminology.expand`'s projection (Phase B) already fixes `expansion.contains` absence (AC 8); `fhir.capabilities` defaults a missing `interaction` to `[]` before mapping (AC 9); `terminology.lookup` picks `value[x]` by key presence (`'valueBoolean' in part ? part.valueBoolean : ...`) rather than `||` chaining, so `false`/`0` survive (AC 10).

#### HTTP bridge example and Compose file

The bridge (`packages/examples/http-bridge`) gets: mandatory bearer/API-key auth on every route but `/health`, exiting at startup if unset (Requirement 14 AC 1); `MCP_SERVICE_PRINCIPAL_*` stripped from the spawned child's environment unless the bridge itself authenticated the caller (AC 2); `cors` middleware with a configured allow-list and no `*` fallback, custom `Access-Control-*` header code removed (AC 3); default bind `127.0.0.1` (AC 4); `package.json` `private: true` added (AC 16, closing L-21 for every example package); per-route rate limiting keyed on authenticated identity or socket address with per-limiter stores (AC 8-10); `npm audit fix` for the Express chain (AC 11); `NODE_ENV` treated as production unless explicitly `development`, no `stack` in error responses, field names only in validation errors, no `originalUrl` echo (AC 12); the generic `/tools/:toolName` route removed or restricted to a read-only allow-list reusing the named routes' middleware (AC 13); `trust proxy` only set from explicit configuration naming a real proxy, and `REQUIRE_HTTPS` made an effective runtime switch (AC 14); request/response shape fixed to match the server's actual tool argument shape, with an `initialize` handshake sent once at startup and child-exit handling with restart/back-off (AC 15). The root `Dockerfile`'s default `CMD` switches to the stdio server, and the bridge's own README is marked as an unsupported example not safe for PHI (B-5 fix, tied to AC 5).

`docker-compose.yml`'s Redis service password becomes `${REDIS_PASSWORD:?REDIS_PASSWORD must be set}` (Requirement 14 AC 6); the previously committed default is treated as burned and never reused (AC 7).

#### Documentation (Requirement 11)

`src/index.ts` and `src/http.ts` read `version` from `package.json` at build/start time via a small generated `src/version.ts` (written by a build step reading `package.json`) instead of the hardcoded `'0.1.0'` literal, so the MCP `initialize` handshake, `server.json`, and the npm package version always agree (AC 1). `docs/SECURITY.md`'s three "FIXED" headings get matching "Status: fixed" bodies with a lane/commit reference (AC 3); its authorization-catch description is broadened to name all ten tool-layer catches once Phase D lands (AC 4). The four broken anchor links are repointed (AC 5). The README/`docs/AI_INTEGRATION.md` rate-limit bucket list is completed to all six buckets, file references drop line numbers, and sample version strings are marked as placeholders (AC 6). README/`docs/SECURITY.md` gain a statement that `fhir.create`/`fhir.update` send data to the configured upstream and that the default upstream is a public demo server unless the maintainer sets `FHIR_BASE_URL` (AC 7, tied to M-28).

### Phase F: Traceability

A new file, `.kiro/specs/mcp-registry-publish-remediation/traceability.md`, is generated at the end of the implementation work: one row per finding ID (B-1..B-6, H-1..H-15, M-1..M-36, L-1..L-26), each naming the requirement, the file(s) changed, and the test that proves closure, or — for findings accepted as-is (for example B-6's Redis password, if the maintainer decides the `with-redis` profile's isolation is sufficient) — the reason, approver, and downgraded severity (Requirement 15 AC 1, 3-4). After all Blocker/High items are closed, the evidence commands from the review report's "Commands Run" table are re-run and a new verdict section is written (AC 2).

## Data Models

### `server.json` (new, repository root)

See the Phase A example above. Validated by `mcp-publisher validate` in CI (Requirement 10 AC 6) and kept in version lockstep with `package.json` by `scripts/sync-manifest-version.mjs`.

### `package.json` diffs

- Root: `repository.url` corrected to the real GitHub URL (H-4).
- `packages/mcp-fhir-server/package.json`: `mcpName`, `license`, `repository` (with `directory`), `publishConfig`, `keywords`, `engines`, `prepublishOnly`, `files` exclusions, `cross-env` devDependency, SDK/zod version bumps — see Phase A/C.
- `packages/examples/http-bridge/package.json`: `private: true`, lockfile refresh for the Express advisory chain.

### `GateRequest` / `GateDecision` (new, `src/tools/security-gate.ts`)

Shapes given in full under Phase B above. `GateDecision.traceId` is the only correlation id created per request; it flows into `SecurityContext`, `PhiGuard` calls, and every `AuditLogger` call for that request.

### `AuditEvent` (changed, `src/security/audit-logger.ts`)

Shape given in full under Phase D above. Backward-incompatible in one respect: `operation` and `error` are now validated and may be rewritten to `(unknown_tool)` / an error-class string respectively — any downstream log consumer matching on raw tool names or raw error text must be updated. This is called out in `CHANGELOG.md`.

### `R4ResourceInfo` (implemented, `src/types/r4-resources.ts`)

`{ category: 'clinical' | 'administrative' | 'financial' | 'conformance' | 'infrastructure'; phiLevel: 'none' | 'minimal' | 'identifiable' | 'restricted'; reason?: string; writable: boolean }`, one entry per each of the 146 R4 types. See "Resource-type coverage" under Phase B.

### Runtime-architecture shapes (target, task 16)

`ToolDefinition` `{ name, permission, schema, executor }`, `DenialReason` with its client-message classes, the resource-policy functions and `Core` from `createCore(config)` are specified under "Runtime architecture (selected: Candidate A)". `GateRequest` and `GateDecision` above remain the runner's pre-execution contract; `GateDecision.message` becomes derived from `DenialReason` in 16.5.

### `HttpTransportConfig` (new, `src/http.ts`)

Shape given in full under Phase C above, driven by `AUTH_TOKEN`, `ALLOW_UNAUTHENTICATED_HTTP`, `HOST`, `ALLOWED_HOSTS`, `ALLOWED_ORIGINS`, `MAX_SESSIONS_TOTAL`, `MAX_SESSIONS_PER_PRINCIPAL`, `SESSION_IDLE_TIMEOUT_MS` environment variables.

### Workflow files

`server.json`-adjacent: `.github/workflows/release.yml` (new `verify`/`publish` jobs, replacing the current single build-and-GitHub-release job) and `.github/workflows/ci.yml` (new pull-request dry-run job). Shapes given under Phase E above.

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system-essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

This feature mixes pure-logic security components (masking engine, classifier, audit field validation, rate limiter, URL/path builders) with infrastructure, CI, and documentation findings. Property-based testing (PBT) is applied where it adds value — pure functions and invariants over a large input space — and explicitly not applied to the infra/CI/docs/startup-configuration findings in Requirements 1, 2, 10, 11, 13, which are covered by example-based and smoke tests instead (see Testing Strategy).

The prework above identified several groups of redundant or combinable properties, consolidated below:

- The H-7/B-3 masking-leak properties (prework 4.1, 4.2, 4.4, 4.5, 4.6) and the end-to-end response-path version (prework 9.7) all restate one invariant — *no canary survives the output path for an authorized-but-masked request* — at different layers (masking engine alone vs. full guard/middleware/logger stack). They are kept as **two** properties (Property 1 unit-level, Property 9 integration-level) rather than six, since the two layers exercise genuinely different code paths (classifier+masking engine vs. the full dispatch stack) even though the invariant they check is the same statement.
- Properties for "mismatched resourceType is rejected" (prework 3.3, 3.4) are one property (Property 3).
- Properties for path-traversal safety (prework 3.5/3.6) are one property (Property 4) stated as a conjunction of a "never escapes" invariant and a round-trip invariant.
- Error-field and operation-field sanitization (prework 7.8/7.9 and 7.10) are closely related but act on different fields with different patterns and different "replace with" literals, so they remain two properties (Properties 12 and 13) rather than being merged, to keep each test's assertion specific to one field.

The runtime-architecture invariants (every tool runs through the runner, one reader of the PHI matrix, one authorization authority, schemas generate `tools/list`, one reader of the environment) are structural and are tested as S1 to S5 in the Testing Strategy, not as numbered properties.

### Property 1: Masking never leaks a canary from an authorized response

*For any* resource shape containing a synthetic canary value placed at any depth in a free-text field, an Identifier-shaped object, a bare Reference, an attachment, a `contained` entry, or `text.div`, and *for any* caller (including no caller), calling `PhiGuard.authorizeAndMaskResource` SHALL either deny the request or return a resource whose serialized form does not contain the canary.

**Validates: Requirements 4.1, 4.2, 4.4, 4.5, 4.6**

### Property 2: NONE-level classification is structure-aware, not type-only

*For any* resource whose type-level default PHI classification is NONE, *if* the resource contains a `contained` array, a `text.div`, or an attachment-shaped object with a `data` field, *then* `PHIClassifier.determineFinalPHILevel` SHALL return a level at or above IDENTIFIABLE for that resource, regardless of its declared `resourceType`.

**Validates: Requirements 4.2**

### Property 3: Write-tool type validation accepts only matching, allow-listed types

*For any* pair of strings `(topLevelResourceType, bodyResourceType)`, the write-tool validator SHALL accept the pair if and only if both strings are equal and the value is on the 20-type allow-list; for every other pair (mismatched, off-allow-list, empty, or case-varying), validation SHALL reject and the body's `resourceType` SHALL remain unchanged by the rejection.

**Validates: Requirements 3.3, 3.4**

### Property 4: Resource path construction never escapes its segment and round-trips cleanly

*For any* string used as a `resourceType` or resource `id`, the path built by `buildResourcePath` SHALL (a) never produce a URL whose authority or scheme differs from the configured base URL's authority and scheme, and (b) when the string matches the documented safe pattern, decoding the corresponding path segment SHALL yield back the original string unchanged.

**Validates: Requirements 3.5, 3.6**

### Property 5: Search parameter validation accepts only well-shaped `params`

*For any* generated `params` object, the search-parameter validator SHALL accept it if and only if every key matches the identifier pattern, every value is a bounded string/number/array, `_count` (if present) is at most 1000, and no key is one of `_include`, `_revinclude`, `_has`, `_filter` unless the advanced-search option is enabled; otherwise it SHALL reject.

**Validates: Requirements 3.9, 3.10**

### Property 6: Search replies never over-disclose suppressed-result metadata

*For any* generated search bundle (a total count, a set of entries each independently marked suppressed or visible) and *for any* caller scope, the tool-layer reply SHALL omit `total` whenever `suppressedCount` is greater than zero, SHALL never return the raw upstream `next` link unchanged, and SHALL include `suppressedCount` only when the caller's scope allows the requested resource type.

**Validates: Requirements 4.11**

### Property 7: The PHI classification cache stays bounded under any insertion sequence

*For any* sequence of resource classifications (varying type, id, and content) exceeding the cache's configured capacity, the cache's entry count SHALL never exceed the configured bound after each insertion.

**Validates: Requirements 4.12**

### Property 8: Host/Origin allow-list enforcement is a precise membership check

*For any* string used as a `Host` or `Origin` header value, the allow-list check SHALL accept it if and only if the string exactly matches an entry in the configured allow-list, for both well-formed and malformed header values.

**Validates: Requirements 5.4**

### Property 9: Request handling never throws past the top-level handler

*For any* string used as a request line, `Host` header, or request URL path (including malformed, oversized, or adversarial values), constructing the request's parsed URL inside the HTTP transport's request handler SHALL never raise an exception that escapes the handler's `try`/`catch`; the process SHALL remain able to answer a subsequent `/healthz` request.

**Validates: Requirements 5.9**

### Property 10: Malformed request bodies never echo into the response

*For any* byte string submitted as a POST body that fails JSON parsing, the HTTP transport's response body SHALL be exactly the fixed `Bad Request` message and SHALL NOT contain any substring of length 8 or more taken from the submitted body.

**Validates: Requirements 5.12**

### Property 11: Session admission and ownership are enforced for any call sequence

*For any* sequence of session-open and session-post operations across any number of distinct callers, (a) the number of concurrently open sessions SHALL never exceed the configured per-total and per-principal caps, and (b) a POST into an existing session SHALL succeed only when the caller's token fingerprint equals the fingerprint recorded when that session was opened.

**Validates: Requirements 5.15, 5.16**

### Property 12: Rate-limiter scoring is a deterministic function of call timing, bounded by connection

*For any* sequence of calls from any number of distinct `connectionId` values, with any inter-call delays, the suspicion score computed for a given `connectionId` SHALL depend only on that connection's own call timing (never on another connection's calls), SHALL never go negative, and SHALL return to a value at or below the blocking threshold after the documented recovery window has elapsed with no further calls from that connection.

**Validates: Requirements 6.1, 6.2, 6.4, 6.5, 6.6**

### Property 13: Rate-limiter internal maps stay bounded under any call volume

*For any* sequence of calls from any number of distinct `connectionId` values, exceeding the configured map-size bound, the size of `requestCounts` and `suspiciousActivity` after cleanup SHALL never exceed their configured bounds, and every evicted entry SHALL be at least as old as the configured age threshold.

**Validates: Requirements 6.3**

### Property 14: One request's audit records always share one traceId and one userId

*For any* simulated request (a tool name, a principal id, a resource type and id) that produces more than one audit record — including the create-then-update case — every record produced for that request SHALL carry the same `traceId` and the same `userId`.

**Validates: Requirements 7.1, 7.2, 7.3**

### Property 15: Audit `error` values are always pattern-safe and never leak the raw message

*For any* thrown value (an `Error` with an arbitrary message, including one containing control characters, long text, or resource-shaped content, or a non-`Error` thrown value), the string passed to `AuditLogger.log` as `error` SHALL match `^[A-Za-z][A-Za-z0-9_.:-]{0,63}$`, and SHALL NOT contain any substring of length 8 or more taken from the original thrown message when that message does not itself match the pattern.

**Validates: Requirements 7.8, 7.9**

### Property 16: Audit `operation` values are always pattern-safe or the fixed placeholder

*For any* string used as a tool name (including one supplied by an untrusted caller), the value written to `AuditLogger.log` as `operation` SHALL either match `^[a-z_]+(\.[a-z_]+)*$` with length at most 64, or SHALL be exactly the literal `(unknown_tool)`; the thrown "unknown tool" error message SHALL NOT contain the original string.

**Validates: Requirements 7.10**

### Property 17: Providers never follow a redirect or buffer past the configured cap

*For any* sequence of HTTP responses from a stub upstream server, including same-origin redirects, cross-origin redirects, and bodies of varying size, the provider's HTTP client SHALL never issue a request to an origin other than the configured base URL's origin as a result of following a redirect, and SHALL never retain a response body larger than the configured `maxContentLength`.

**Validates: Requirements 12.1, 12.2**

### Property 18: Terminology lookup preserves every present value, including falsy ones

*For any* lookup "part" object containing one FHIR `value[x]` variant key with any value (including `false`, `0`, an empty string, or a populated value), the handler's selected output value SHALL equal the input value whenever the corresponding key is present on the object, and SHALL be absent only when no `value[x]` key is present at all.

**Validates: Requirements 12.10**

## Error Handling

Error handling follows one rule introduced by this remediation and applied uniformly: **a caught error's raw message never crosses a trust boundary** (to a client response or to an audit record) without first passing through `AuditLogger.errorClass()` or an equivalent fixed-vocabulary mapping. This replaces today's inconsistent per-handler `error instanceof Error ? error.message : 'Unknown error'` pattern (ten sites named in M-13) with one convention:

| Layer | On error | Client sees | Audit record carries |
|---|---|---|---|
| Tool handlers (`fhir-tools.ts`, `terminology-tools.ts`) | catch, classify, respond | fixed message + error class or HTTP status | `AuditLogger.errorClass(error)`, bounded `operation` |
| `authorizeAndPrepare()` gate | deny with reason code | `Create denied: <reason code>` (no raw message) | reason code, `traceId`, principal id (if any) |
| `http.ts` request listener | catch at top level | `400`/`500` with fixed text body, `text/plain` | `AuditLogger.errorClass(error)` via `operation: 'http.request'` |
| `http.ts` unhandled rejection | process-level handler | n/a (connection may drop, process stays up) | `AuditLogger.errorClass(reason)` via `operation: 'http.unhandled_rejection'` |
| Providers (`fhir-provider.ts`, `terminology-provider.ts`) | axios error (timeout, network, 4xx/5xx) | upstream status code only, never the upstream response body | status code class (`upstream_4xx`, `upstream_5xx`, `upstream_timeout`, `upstream_network_error`) |
| Startup validation (manifest sync, base-URL parsing, `AUTH_TOKEN`/`AUDIT_HASH_KEY` length checks) | `process.exit(1)` after one stderr line | n/a (process does not start) | n/a (no audit subsystem running yet) — stderr line names the failed check, never a secret value |

Fail-closed defaults introduced or preserved by this design:

- Missing `connectionId` in `authorizeAndPrepare()` → deny (new; Requirement 6.2).
- Permission check failure for a write tool → deny before any provider call (new; closes B-4).
- Classifier/masking engine throwing while resolving nested rules → apply the RESTRICTED rule set, not the type-level floor (Requirement 4.18, existing partial behavior tightened).
- `ENABLE_AUDIT=false` → write tools refused, not just IDENTIFIABLE/RESTRICTED reads (extends existing behavior per Requirement 7.16).
- Any unrecognized `server.json`-adjacent environment variable value (bad `PHI_MODE`, bad scope, short `AUDIT_HASH_KEY`, short `AUTH_TOKEN`, missing `FHIR_BASE_URL` without the demo opt-in) → `process.exit(1)` with a stderr message naming the check, consistent with the existing `parsePhiGuardMode`/`parseScopes` convention.
- Redirect received by a provider's HTTP client → not followed (`maxRedirects: 0`), surfaced to the tool handler as `upstream_redirect_refused`, not silently followed.

Denial replies follow the typed-reason table in "Typed denial reasons" (Architecture). After task 16.5 there are three client texts: `Access denied`, `Invalid arguments`, and the distinct `Rate limit exceeded, retry later` for `rate_limited` only. Because the rate-limit stage runs after the permission check, the distinct text never tells an unauthorized caller which grants exist. Until 16.5 lands, a rate-limited call returns `Access denied`. The executors no longer build their own error text after 16.4; the runner maps an executor failure to the fixed reply and the audit error class.

## Testing Strategy

### Unit tests (example-based)

Unit tests cover specific scenarios, edge cases, and integration points that are not well-suited to randomization:

- **Manifest and metadata** (Requirement 1, 2): `server.json` validates against the schema via `mcp-publisher validate` in CI; `npm pack --dry-run` output asserted to list exactly the expected runtime files plus `README.md`/`LICENSE` and nothing under `dist/tests/` or `*.map`; `mcpName` equals `server.json`'s `name`.
- **Startup fail-closed checks** (Requirement 5.1-5.2, 12.3-12.7): one test per discrete branch — unset `AUTH_TOKEN`, empty `AUTH_TOKEN`, short `AUTH_TOKEN`, `ALLOW_UNAUTHENTICATED_HTTP=true` opt-out, missing `FHIR_BASE_URL`, `FHIR_ALLOW_PUBLIC_DEMO=true` opt-out, token paired with a default URL, `http:` on a non-loopback host, embedded userinfo in a base URL, short `AUDIT_HASH_KEY`.
- **FHIR edge cases** (Requirement 12.8, 12.9): `terminology.expand` with an expansion missing `contains`; `fhir.capabilities` with a resource entry missing `interaction`.
- **Policy-decision regression** (Requirement 4.16): `Organization` lookup behavior fixed to the chosen MINIMAL/`id`-exclusion decision.
- **Golden corpus migration** (Requirement 9.9): the five `permissive`-mode golden cases re-pointed to `path: guard, mode: safe`; new anonymous-caller and NONE-level-carrier golden cases added; all `expected.json` files re-asserted to show no canary leak.
- **HTTP transport scenarios** (Requirement 5.9-5.10 as concrete regressions, 5.17): the exact `Host: "a b"` crash scenario from the review, followed by a successful `/healthz`; constant-time token comparison correctness for a handful of matching/non-matching pairs (timing itself is not asserted in tests — see note below).
- **Dependency and CI gates** (Requirement 8.5, 9.1, 10.6, 10.15): `npm audit --omit=dev --audit-level=high` exit code; `npm test` zero failures; pull-request dry-run job assertions.
- **Bridge and Compose** (Requirement 14): bearer-auth-required startup check, `NODE_ENV` handling, generic-route removal/restriction, `REQUIRE_HTTPS` effectiveness — each as a small number of concrete request/response examples against the bridge's Express app.
- **Documentation consistency** (Requirement 11): link-anchor existence, version-string consistency between `package.json`, `server.json`, and the `initialize` handshake.

Unit tests intentionally stay few per topic; property tests below absorb the input-space coverage.

### Property-based tests

A JavaScript/TypeScript property-based testing library (`fast-check`, already idiomatic for this codebase's language and test runner — Jest) is added as a pinned devDependency. Each property from the Correctness Properties section is implemented as a single property test configured for a minimum of 100 iterations, tagged with a comment referencing its design property:

```typescript
// Feature: mcp-registry-publish-remediation, Property 1: Masking never leaks a canary from an authorized response
test.prop([canaryResourceArbitrary, callerArbitrary], { numRuns: 100 })(
  'masking never leaks a canary from an authorized response',
  async (resource, caller) => {
    const result = await phiGuard.authorizeAndMaskResource(resource, caller);
    if (result.allowed) {
      expect(JSON.stringify(result.resource)).not.toContain(CANARY_VALUE);
    }
  }
);
```

Custom `fast-check` arbitraries are built for: FHIR-resource-shaped trees with a canary injectable at a controlled set of positions (free text, Identifier-shaped object, bare Reference, attachment, `contained`, `text.div`); `(topLevelResourceType, bodyResourceType)` string pairs (including the 20 valid types, near-miss casing, and adversarial strings like `../admin`); `params` objects with randomized key/value shapes; search-bundle shapes with randomized suppression patterns; call-sequence generators for the rate limiter and session registry (a list of `{ connectionId, timestampOffsetMs }` operations); thrown-value generators for the audit error/operation properties (including non-`Error` throws and strings with control characters); redirect-chain and body-size generators for the provider HTTP-client properties.

Properties 1, 2, 9 (masking leak prevention) are the highest-value tests in this suite — they are the automated form of the manual probes the review report ran by hand for B-3 and H-7, generalized across the full input space instead of a handful of cases.

Properties involving timing (Property 12's recovery window, Property 9's crash-survival) use an injectable clock rather than real `setTimeout`/`Date.now()` delays, so 100+ iterations run quickly and deterministically.

### What is explicitly not property-tested

Per the PBT-applicability assessment, the following are covered by example-based/integration/smoke tests only, not PBT: npm/registry publish mechanics (Requirement 1, 2), CI/release pipeline wiring (Requirement 10), documentation content (Requirement 11), maintainer confirmations (Requirement 13), and discrete startup-configuration checks (Requirement 5.1-5.2, 12.3-12.7) whose input space is a handful of enumerable branches rather than a wide value space. These are infrastructure/configuration/content concerns where a fixed number of examples finds every realistic bug; 100 randomized iterations over, say, "is `AUTH_TOKEN` set" would not find more bugs than two.

### Coverage targets

`jest.config.js` thresholds move from a single global 80% figure (currently unmet) to per-directory thresholds that the suite meets today, with `src/security/**` and `src/http.ts` raised to 80% as Phase B/C/D land (Requirement 9.3). `test-baseline.json`'s `knownFailures` is emptied once the 8 currently-failing tests are resolved by fixing the underlying code or the test, per the Organization policy decision recorded for the MINIMAL-level question (Requirement 9.1, 9.2).

### Structural tests for the runtime architecture (task 16)

The invariants S1 to S5 under "Design-induced invariants" are example-based structural tests, not property-based tests: their input space is the set of source files and registered tools, which is small and enumerable, so randomized iterations would add nothing. They are numbered S1 to S5 so Properties 1 to 18 keep their numbers.

- **S1** every registered tool executes through the runner; no executor module imports the gate, guard or audit logger (16.4).
- **S2** `RESOURCE_PHI_MATRIX` is imported only by the resource-policy module; a scan of `src` excluding test files fails on any other importer (16.1).
- **S3** a principal with only gate-granted permissions behaves identically before and after the engine's own grants are removed; no `admin` or `phiAccessLevel` grant remains in the engine (16.1).
- **S4** `tools/list` and the registry have the same tools, and each published JSON Schema agrees with its zod schema on a sample set of valid and invalid inputs (16.3).
- **S5** no `process.env` read for runtime configuration outside the composition root and the startup and listener config parsers (16.2).

Existing tests are the regression net for every task 16 step and must stay green unchanged: the golden corpus, Properties 1 to 18, the response-path suite, the loopback and startup tests, and the coverage thresholds. Task 16.5 is the one place expected outputs change (the rate-limit reply text); the e2e expectations and docs are updated in the same change.

### Integration and handler-level tests

A new suite exercises `handleRead`, `handleSearch`, and `handleCreate` against a stub `FhirProvider`, asserting on the final client payload and the resulting audit record end-to-end (Requirement 9.8) — this is the layer where B-3/B-4/M-11's manual probes become permanent regression coverage. A separate `http.ts` test suite runs the transport over a loopback port, covering auth on/off, malformed `Host`, and session reuse (Requirement 9.5). Provider tests run against a local stub HTTP server for redirect, oversized-body, timeout, and hostile-id scenarios (Requirement 9.6, shared fixtures with Property 17).
