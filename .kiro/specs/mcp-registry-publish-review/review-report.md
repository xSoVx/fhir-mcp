# MCP Registry Publish Review Report

## Scope and Method

- Review date: 2026-11-26
- Baseline commit: `33b90a1`
- Target: `@fhir-mcp/server` (`packages/mcp-fhir-server`) plus `packages/examples/http-bridge`, docs, root files and CI workflows.
- Method: read-only review passes using file inspection and the allow-listed evidence commands from design.md. No source, configuration, or documentation file is modified.
- Baseline (`git status --porcelain` at start of review):

```
?? .kiro/
```

  The working tree has no tracked-file modifications. The only entry is the untracked `.kiro/` directory, which holds this spec and this report. At the final check (task 11.2), only `.kiro/` may differ from this baseline, and within it only `review-report.md` may be added by the review.

- Confidence labels: **Verified** (observed in a cited file, command output or probe), **Inferred** (a reasonable conclusion not directly observed), **Unverified** (could not be confirmed here). Where severity was ambiguous the higher level was assigned and the confidence set to Inferred, per the design rubric. Overlapping working-pass items were merged; each Finding names the pass ids it merges.
- Runtime probes ran only in throwaway copies under `%TEMP%` (deleted afterwards) or on single modules; none touched the workspace. The workspace has no `node_modules`.
- Repository state note: at the end of pass 5b `git status --porcelain` showed ` M package-lock.json` in addition to the baseline `?? .kiro/`. No command run by the review writes there (root version string `0.1.0` to `1.0.0` and a removed stub `@types/joi` entry; looks like an `npm install` refresh by someone else, Unverified). It was not reverted because it may be the maintainer's work. It must be confirmed with the maintainer or reported as an unexplained difference at the final check (task 11.2); it is not a review side effect.
- Final self-check (task 11.2): `git status --porcelain` shows ` M package-lock.json` and `?? .kiro/`. Compared with the baseline, `package-lock.json` is the only difference outside `.kiro/`; within `.kiro/` the review wrote only `review-report.md`. The `git diff` summary is `1 file changed, 7 insertions(+), 16 deletions(-)`: the root, `@fhir-mcp/server` and `@fhir-mcp/http-bridge` versions change from `0.1.0` to `1.0.0` (the three `package.json` files now say `1.0.0`), the stub `@types/joi` dev entry is removed (no `package.json` lists it), and the server's `devDependencies` gain `eslint` and the two `@typescript-eslint` packages (the server `package.json` lists them). The lockfile was therefore brought in line with the current `package.json` files. Its modification time (2026-11-26 12:09) is later than `package.json` (11:00) and falls on the review date, so the review cannot rule out that an npm command run in the workspace (`npm audit`, `npm pack`, `npm publish --dry-run`) refreshed it; no command is known to write there. This is a difference from the baseline, so Property 7 is not met without a decision from the maintainer. It was not reverted. The maintainer should confirm whether the lockfile change is intentional; if it is not, `git checkout -- package-lock.json` restores it.
- Self-check results (task 11.2): all 83 Findings have an ID, Severity, Area, Location, Confidence, Description, Evidence (at least one entry that is not only a doc reference), and Suggested Fix; IDs are sequential per severity and ordered Blocker, High, Medium, Low; Summary counts match the Findings by Severity and Area; the Verdict lists exactly B-1 to B-6; a scan found no 9-digit number, phone-shaped string or credential-shaped value in the report; skipped or blocked commands (`test:e2e`, `test:http`, the `.claude` read) are not cited as having run.
- Unverified items: ownership of the `@fhir-mcp` npm scope (M-4); content of `.claude/settings.local.json` (L-5, the agent's tool policy refused to read it); whether the registry rejects an old SDK (H-5); the JSON schema's exact required fields (B-1); the repository's default `GITHUB_TOKEN` permission and branch protection (M-35); root `npm run lint` and `npm run typecheck` in the CI form; `npm run test:e2e` and `npm run test:http` (skipped).

**Passing checks (confirmed, no Finding):**
- Registry and packaging: root `private: true` does not block `npm publish -w @fhir-mcp/server` (use the workspace form); `main` and `bin` point at one entry file with a shebang and resolve after a build; `files` keeps `src`, root scripts, docs and workflows out of the tarball; `http-bridge` cannot enter the `@fhir-mcp/server` tarball (101-file listing, none under `http-bridge` or `examples`); root `LICENSE` and `license: MIT` agree; `npm ci --ignore-scripts` on the committed lockfile, the TypeScript build and `tsc --noEmit` succeed.
- Docs match source for: the eight documented tools (exactly the eight `case` arms in `index.ts`); the tool argument names checked; the 13 documented environment variables and their defaults; `PHI_MODE` accepting only `safe` or `trusted` and failing otherwise; the 20-type allow-list (excluding `DocumentReference`); `AUTH_TOKEN` as a timing-safe secret open when unset; the bridge-only variables being absent from the server source; `AUDIT_SINK`; the removed variables not being read.
- PHI: `phi-guard.ts` fails closed (bad `PHI_MODE` is a startup error, any exception returns `authorized: false` with the class only); unknown resource types default to RESTRICTED; attachment `data` and `url`, extensions (whitelist rebuild, including `_primitive`), names, birth dates, addresses, telecom, identifiers, references, display text, `meta.source`, narrative `text` and `note` are removed or tokenised for IDENTIFIABLE resources; ids and `fullUrl` are tokenised idempotently; the masking engine uses a per-process HMAC key, bounded caches, cycle and depth guards (depth cap 20); `fhir.create`, `fhir.update`, `fhir.capabilities`, `terminology.lookup` and `terminology.translate` return only fixed projections; `Bundle`, `Media`, `Binary`, `RelatedPerson`, `Person`, `Coverage` and unlisted types are RESTRICTED and fail closed; the emergency-grant route is unreachable.
- Audit and logs: metadata is a recursive allow-list with hashing of identifier keys (keyed HMAC, `AH_` prefix), depth and length caps; `resourceType` is constrained to the matrix vocabulary; search `params` and request bodies are not logged; validation failures are logged as field path plus rule code; audit goes to stderr by default; with `ENABLE_AUDIT=false` PHI-type requests are refused; the golden corpus is hermetic, not vacuous and records no canary leak; fixtures hold only synthetic values (the canary is the IL-Core specification example) and a scan found no credential, phone or email shapes in `src/tests/`.
- AuthZ and transport: no client-supplied header, claim or body field becomes identity (only `Authorization`, checked against the secret, and `Host`); absence of a principal means denial; misconfigured principals are startup errors; no `catch` under `src/security` lets a request through; no caller-controlled value selects the upstream host (`fhir.capabilities` ignores `baseUrl`; a protocol-relative type raises `Invalid URL`); TLS verification is never disabled; 30 s timeouts are set on both providers; upstream tokens come only from the environment and are not logged or returned; no stack trace or file path is returned by the server's tools; `http.ts` authenticates every route except `/healthz` in constant time, sends no CORS headers, limits POST bodies to 4 MB and uses v4 UUID session ids.
- Secrets: no private key, npm, GitHub, AWS or Slack token, JWT, long bearer literal or URL-embedded credential in the working tree or in git history (65 commits searched; no `.env`, `.pem`, `.key`, `.npmrc` or credentials file ever added); the remaining scan hits are documentation, test or script placeholders.
- CI: `ci.yml` runs `npm ci`, typecheck, test typecheck, build, lint and `test:gate` on Node 18, 20 and 22 with current checkout and setup-node majors; neither workflow uses `pull_request_target`, a self-hosted runner or `workflow_run`; the only secret referenced is `secrets.GITHUB_TOKEN` by name; `test:gate` reports 0 regressions; the PHI classifier, masking engine, scrubber and authorization engine each have 84 to 96 percent statement coverage.

## Publish-Readiness Verdict

**FAIL. 6 Blocker findings must be resolved before publishing `@fhir-mcp/server` to the MCP Registry.**

- B-1: `server.json` is missing, so nothing can be published to the MCP Registry
- B-2: `mcpName` is missing from `packages/mcp-fhir-server/package.json`
- B-3: Responses for NONE-level resource types and `terminology.expand` bypass the masking engine
- B-4: Write tools perform no authorization, validate a different `resourceType` than they gate and send, and place that value unencoded in the upstream URL path
- B-5: The HTTP bridge example has no authentication, binds all interfaces, answers any origin when `ALLOWED_ORIGINS` is unset, and forwards its environment to the server it spawns
- B-6: `docker-compose.yml` commits a working default password for the optional Redis service

Notes for the maintainer:
- Only B-1 and B-2 block registry acceptance outright (the verdict is FAIL on these two alone). B-3 and B-4 are PHI and authorization Blockers under the rubric. B-5 and B-6 are Blockers by rule (exposure of PHI to an unintended party; a committed credential) and can reasonably be downgraded as stated in each Finding, because the bridge is not in the published tarball and the Redis service is optional, unexposed and unused.
- Fix order that unblocks publishing with the least rework: B-1 and B-2 together with H-3 (build before publish), H-4, M-2 and M-3; then B-3 and B-4 with the tests in H-13; then H-1, H-2, H-5 and H-6 before the first publish, because the npm version is immutable and `server.json` pins it.
- The MCP Registry documentation marks the registry as "in preview", so requirements may change before publishing; recheck the fetched pages (Sources Consulted) at publish time.
- Unverified items that could change the verdict: ownership of the `@fhir-mcp` scope (M-4) and the content of `.claude/settings.local.json` (L-5).

## Summary

Counts are by Severity and Area after merging; the Findings section below contains the same 83 Findings (6 Blocker, 15 High, 36 Medium, 26 Low).

| Severity | Publish Readiness | Docs & Licensing | Deps & Build | PHI Protection | AuthZ/Identity/Audit | Providers & Transport | Tests & CI | Total |
|---|---|---|---|---|---|---|---|---|
| Blocker | 2 | 0 | 0 | 1 | 1 | 2 | 0 | 6 |
| High | 2 | 0 | 2 | 2 | 2 | 3 | 4 | 15 |
| Medium | 4 | 4 | 2 | 6 | 9 | 7 | 4 | 36 |
| Low | 1 | 2 | 3 | 7 | 4 | 4 | 5 | 26 |
| **Total** | 9 | 6 | 7 | 16 | 16 | 16 | 13 | 83 |

## Findings

Each Finding lists Area, Location, Confidence, Description, Evidence, Suggested Fix and, where overlapping items were combined, the working-pass ids it merges. Evidence kinds: file, command_output, test_result, doc_reference. No secret value, personal identifier or contact detail is reproduced.

### Blocker

#### B-1: `server.json` is missing, so nothing can be published to the MCP Registry
- **Area**: Publish Readiness
- **Location**: repository root, `server.json` (absent)
- **Confidence**: Verified
- **Description**: `mcp-publisher publish` reads a `server.json` manifest. None exists anywhere outside `node_modules`.
- **Evidence**:
  - command_output: `Test-Path .\server.json` returned `False`; a recursive search outside `node_modules` found nothing.
  - doc_reference: https://modelcontextprotocol.io/registry/quickstart (required flow and fields).
- **Suggested Fix**: Add `server.json` at the root (start from `mcp-publisher init`) with `$schema` (`https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`), `name` equal to `mcpName` (B-2), a `description` of at most 100 characters, an exact `version` equal to the npm version, `repository` (`url` plus `source: github`), and `packages[0]` with `registryType: npm`, `identifier: @fhir-mcp/server`, the same exact version and `transport.type: stdio`. List `environmentVariables`: `FHIR_BASE_URL` (required), `FHIR_TOKEN` and `TERMINOLOGY_TOKEN` and `AUDIT_HASH_KEY` (`isSecret: true`), `TERMINOLOGY_BASE_URL`, `PHI_MODE`, `ENABLE_AUDIT`, `MCP_SERVICE_PRINCIPAL_ID`, `MCP_SERVICE_PRINCIPAL_SCOPES`, `AUDIT_SINK`. Run `mcp-publisher validate`. The exact required/optional split lives in the JSON schema, which this review did not fetch.
- **Merged from**: PR-1

#### B-2: `mcpName` is missing from `packages/mcp-fhir-server/package.json`
- **Area**: Publish Readiness
- **Location**: `packages/mcp-fhir-server/package.json` (no `mcpName` key)
- **Confidence**: Verified for the absence; the suggested value is Inferred
- **Description**: The registry verifies npm ownership by reading `mcpName` from the published package and comparing it with `name` in `server.json`. The key is absent. For GitHub authentication the format is `io.github.<github-user-or-org>/<server>`; for DNS or HTTP authentication it is reverse-DNS. The key must be present in the exact version that is published to npm.
- **Evidence**:
  - file: `packages/mcp-fhir-server/package.json` keys present: `name`, `version`, `description`, `main`, `type`, `bin`, `scripts`, `dependencies`, `devDependencies`, `files`.
  - command_output: `git remote -v` shows `origin` at `https://github.com/xSoVx/fhir-mcp`.
  - doc_reference: https://modelcontextprotocol.io/registry/package-types.md and https://modelcontextprotocol.io/registry/authentication.md.
- **Suggested Fix**: Add `"mcpName": "io.github.xSoVx/fhir-mcp"` and use the same string as `name` in `server.json`. The owner `xSoVx` is inferred from the git remote; the maintainer must confirm it is the account that will authenticate (the device-flow login covers a personal namespace only; an organisation namespace needs a PAT or GitHub OIDC). Publish to npm after adding the key.
- **Merged from**: PR-2

#### B-3: Responses for NONE-level resource types and `terminology.expand` bypass the masking engine, so contained patients, narrative, extensions and attachment data reach the client intact
- **Area**: PHI Protection
- **Location**: `src/security/phi-authorization-engine.ts` (`allow-unmasked-non-phi`, `case PHILevel.NONE`); `src/security/phi-guard.ts` (masking only `if (authResult.requiresMasking)`); `src/security/phi-classifier.ts` (`determineFinalPHILevel`); `src/tools/terminology-tools.ts:98-121`; `src/providers/terminology-provider.ts:25-27`
- **Confidence**: Verified for the NONE path (probe) and for `terminology.expand` (source); severity is a judgment call, so the maintainer may reasonably reduce it after the fix
- **Description**: A resource whose type is NONE-level (`ValueSet`, `CodeSystem`, `StructureDefinition`, `CapabilityStatement`) is returned exactly as the upstream sent it; none of the structural masking passes run. The classifier raises a NONE resource only when it finds a `reference` starting with `Patient/`. A contained `Patient`, a `text.div`, a `description`, an attachment `data` blob or extension values do not trigger it. The probe returned every synthetic marker intact for `Library`, `ValueSet`, `Measure` and `PlanDefinition` carrying a contained patient, for an authorised caller and for a caller with no identity. The tool-layer identity gate keys on the requested type, so those four types are readable by an anonymous caller. `terminology.expand` is a second path: the upstream reply is serialised whole. This is the pattern Requirement 4.3 names. Rated Blocker because the recipient can be anonymous and the rubric assigns the higher level when ambiguous; a normal deployment holds no patient data in these types, which is the argument for lowering it once fixed.
- **Evidence**:
  - test_result: probe calling `PhiGuard` with synthetic markers, `safe` mode: narrative, description, extension, contained family and given name, attachment data and title all present in the output for NONE-level types, for a `null` user as well; a `Patient` for the same user is denied.
  - file: `src/security/phi-authorization-engine.ts:170-173`, `:411-412`; `src/security/phi-guard.ts:125-129`; `src/security/phi-classifier.ts:155-158`.
  - file: `src/tools/terminology-tools.ts:116` (`JSON.stringify(expansion, null, 2)`); `src/security/security-middleware.ts:281-285` (identity required only for IDENTIFIABLE or RESTRICTED requested types).
- **Suggested Fix**: Run the structural masking passes for every allowed resource, including NONE (return `allow-masked` with the global rules). Raise a NONE resource to IDENTIFIABLE when it has `contained`, `text.div` or attachment `data`. Return a projection from `terminology.expand` (`url`, `version`, `expansion.total`, `contains[].system/code/display`) or send the reply through the masking path. Add golden and handler-level tests (H-13).
- **Merged from**: PHI-1

#### B-4: Write tools perform no authorization, validate a different `resourceType` than they gate and send, and place that value unencoded in the upstream URL path
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/tools/fhir-tools.ts:389-500` (`handleCreate`, `handleUpdate`); `src/security/identity.ts:82-87` (`SCOPE_GRANTS`); `src/security/security-middleware.ts:281-285`; `src/security/input-validator.ts:329-380`; `src/providers/fhir-provider.ts:80`, `:90`
- **Confidence**: Inferred (the missing checks and the path escape are Verified; an end-to-end anonymous write was not run)
- **Description**: Three linked defects on the write path.
  - No authorization: the handlers call `processRequest` and then the provider. Nothing reads `user.permissions`; the permission `patient:write` is produced by three scopes and consumed nowhere. A principal with a read-only scope can create and update. For NONE-level types no identity is required at all, so an anonymous caller reaches the upstream with the server's own `FHIR_TOKEN`.
  - Wrong field checked: the compliance gate and the upstream URL use the top-level `args.resourceType`, which is never validated on create and update. The validator checks only `args.resource.resourceType`, and the handler then overwrites the body type with the top-level value.
  - URL path escape: with any bound principal an arbitrary string is classed RESTRICTED and passes the gate, and the provider interpolates it unencoded. In the probe, a `resourceType` of `../admin` became `POST /admin` on the same host with the `Authorization` header and body. Host change is not possible (`//host/x` raised `Invalid URL`).
  The tool description says "requires write permissions", which the code does not implement. Blocker because the rubric names authorization default-allow as a Blocker example; a maintainer can lower it to High if write tools are removed from the published tool list or gated as below.
- **Evidence**:
  - file: `src/tools/fhir-tools.ts` `handleCreate` and `handleUpdate`: `processRequest(...)` then `fhirProvider.create(...)` or `update(...)`, with no `PhiGuard` or permission call; `{ ...input.resource, resourceType: input.resourceType }`.
  - grep: `patient:write` in `src/**/*.ts`: three matches, all in `identity.ts`, no consumer.
  - file: `src/security/input-validator.ts:329-346` (create validates the body only) versus `:310-314` (read validates `args.resourceType`).
  - test_result: axios 1.12.0 probe with the provider's client options: `post('/' + '../admin')` with base `http://<host>/fhir` arrived as `POST /admin`, `Authorization: present`.
- **Suggested Fix**: Enforce one write decision before the provider: require a resolved principal holding `patient:write` for every write, and a separate grant (or deny) for RESTRICTED types; or remove `fhir.create` and `fhir.update` from the published tool list until that exists. In `validateCreateArgs` and `validateUpdateArgs` require `args.resourceType` to pass the 20-type allowlist and equal `args.resource.resourceType`; do not overwrite the body type. In the provider, validate `^[A-Z][A-Za-z]{1,63}$` for types, the existing id pattern for ids, and use `encodeURIComponent` per segment. Add tests for no identity, read-only identity, write identity, mismatched types and `../x`, `a/b`, `a?b`, `a#b`, `//host/x`.
- **Merged from**: AI-1, AI-2, PV-1

#### B-5: The HTTP bridge example has no authentication, binds all interfaces, answers any origin when `ALLOWED_ORIGINS` is unset, and forwards its environment (including any service principal) to the server it spawns
- **Area**: Providers & Transport
- **Location**: `packages/examples/http-bridge/src/index.ts` (all routes, `spawn(... env: { ...process.env, ... })`, `app.listen(PORT, ...)`); `packages/examples/http-bridge/src/security/headers.ts` (`Access-Control-Allow-Origin` line); root `Dockerfile` (`CMD` runs the bridge); `docker-compose.yml` (`ports: "3002:3001"`); `packages/mcp-fhir-server/src/index.ts:103-104`
- **Confidence**: Inferred (each mechanism is Verified; no upstream PHI was fetched through the bridge)
- **Description**: Every route forwards to the stdio server without checking any credential. The stdio server binds `MCP_SERVICE_PRINCIPAL_ID` and `MCP_SERVICE_PRINCIPAL_SCOPES` from its environment for every call, and the bridge spawns it with `...process.env`. An operator who follows the docs to enable masked PHI access and runs the bridge therefore grants those scopes to every network client. `AUTH_TOKEN` is read only by `http.ts` and has no effect on the bridge. With `ALLOWED_ORIGINS` unset, preflights from any origin get `ACAO: *`, so a web page on the same network can call it from a user's browser. Output is masked (`PHI_MODE=safe` is forced) but still carries H-7 gaps. The docs do not say the bridge has no authentication. The repository's Docker image runs this bridge by default. It is not in the `@fhir-mcp/server` tarball, which is why the maintainer can reasonably lower it to High if the bridge and the Docker default are removed or marked unsafe for PHI.
- **Evidence**:
  - test_result: bridge probe with defaults: `GET /tools` with no credential returned 200 and 8 tools; preflight from a foreign origin returned 204 with `ACAO=*` and `Access-Control-Allow-Credentials: true`.
  - file: `http-bridge/src/index.ts` (`env: { ...process.env, FHIR_BASE_URL: ..., PHI_MODE: 'safe', ENABLE_AUDIT: 'true' }`; no auth middleware on any route); `headers.ts` (`res.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGINS || '*')`).
  - file: `Dockerfile` `CMD`; `docker-compose.yml` port mapping; grep: `AUTH_TOKEN` not read under `packages/examples/http-bridge/src`.
- **Suggested Fix**: Require a bearer token or API key on every bridge route except `/health`, failing at startup if none is set. Strip `MCP_SERVICE_PRINCIPAL_*` from the child environment unless the bridge authenticated the caller. Remove the custom `Access-Control-*` headers and let `cors` decide with no wildcard default. Bind to `127.0.0.1` by default. Mark the bridge as an unsupported example and change the Docker default `CMD` to the stdio server.
- **Merged from**: BR-1

#### B-6: `docker-compose.yml` commits a working default password for the optional Redis service
- **Area**: Providers & Transport
- **Location**: `docker-compose.yml:65`, `:67` (`${REDIS_PASSWORD:-<default>}` expansions; value not reproduced)
- **Confidence**: Verified for presence; exposure is Inferred
- **Description**: If `REDIS_PASSWORD` is unset, Redis starts with a password that anyone can read in the public repository. Requirement 6.5 and the rubric make a committed credential a Blocker. Mitigations: the service sits behind the `with-redis` profile, publishes no host port, and nothing in the repository connects to Redis (the bridge uses an in-memory store). The maintainer can reasonably lower it to Low on those grounds; the fix takes one line.
- **Evidence**:
  - command_output: secret scan hits `docker-compose.yml:65 [pw-default]` and `:67 [pw-default]`, classification `compose-default-password-expansion`.
  - file: `docker-compose.yml` `redis` service (`profiles: [with-redis]`, no `ports`).
- **Suggested Fix**: Use a required variable (`${REDIS_PASSWORD:?REDIS_PASSWORD must be set}`) or remove the unused `redis` service. Treat the current default as public and do not reuse it.
- **Merged from**: SS-1


### High

#### H-1: The HTTP transport is open by default, binds all interfaces, has no Host or Origin validation, and its bind address is undocumented
- **Area**: Providers & Transport
- **Location**: `src/http.ts` (`authenticate()` first branch `if (!this.authToken)`; `httpServer.listen(port, '0.0.0.0', ...)`, line 325); `README.md` configuration table and `docs/SECURITY.md` (no statement of the bind address); SDK 0.5.0 `dist/server/sse.js`
- **Confidence**: Verified for the missing checks and the bind; the browser-driven attack is Inferred
- **Description**: `AUTH_TOKEN` unset or set to an empty string leaves `/sse` and `/mcp` open to anyone who can reach the port, which is bound to every interface with no `HOST` option. The docs describe "open when unset" but never say the server listens on all interfaces. The server accepts any `Host` and `Origin`; it sends no CORS headers, but DNS rebinding removes that protection, and SDK 0.5.0 has no host or origin check (advisory GHSA-w48q-cv73-mx4w, see H-5). In open mode an anonymous caller reaches NONE-level reads (B-3), NONE-level writes (B-4), `fhir.capabilities`, the terminology tools and H-2. IDENTIFIABLE and RESTRICTED reads stay denied because no principal is bound. This contradicts the fail-closed contract that `identity.ts` and the PHI engine apply elsewhere (a bad `PHI_MODE` or scope aborts startup).
- **Evidence**:
  - test_result: transport probe: `GET /sse` with `Host: rebind.attacker.example` and a foreign `Origin` returned 200 and a session id, with no `ACAO`; with a token set, a missing or wrong token returned 401.
  - file: `src/http.ts` `authenticate()` (`if (!this.authToken) { return { allowed: true }; }`), `:325` (`listen(port, '0.0.0.0', ...)`); banner prints `Authentication: DISABLED` and does not exit.
  - grep: no match for `0.0.0.0` or `127.0.0.1` in `README.md` or `docs/*.md`.
- **Suggested Fix**: Refuse to start HTTP mode without a non-empty `AUTH_TOKEN` of a minimum length unless `ALLOW_UNAUTHENTICATED_HTTP=true` is set, and treat an empty string as an error. Default the bind address to `127.0.0.1` with a documented `HOST` variable. Reject requests whose `Host` or `Origin` is not on an allow-list. Document the bind address and the open-when-unset behaviour in the README and `docs/SECURITY.md`, and list `AUTH_TOKEN` as `isSecret` in `server.json`. When upgrading the SDK, move to its current HTTP transport with rebinding protection.
- **Merged from**: AI-4, HT-2, DL-6

#### H-2: One request with a malformed `Host` header terminates the HTTP server process
- **Area**: Providers & Transport
- **Location**: `src/http.ts` POST `/mcp` branch (`new URL(req.url, \`http://${req.headers.host}\`)`) inside an `async` request listener with no `try`/`catch`; `server.runHttp().catch(console.error)` does not cover per-request callbacks
- **Confidence**: Verified
- **Description**: `new URL()` throws on an invalid authority, the throw becomes an unhandled rejection, and Node 15+ exits. In open mode (the documented default, H-1) any client that reaches the port can stop the server with one request and drop every SSE session. With `AUTH_TOKEN` set, only a holder of the token can. Other unguarded awaits in the same callback (`connect()`, `handlePostMessage()`) can fail the same way (Inferred).
- **Evidence**:
  - test_result: open mode, one raw request `POST /mcp?sessionId=x` with `Host: a b`: process `exited=true code=1`, stderr `Invalid URL`, next `/healthz` got `ECONNREFUSED`. With a token and no credentials the process survived (401); with a valid token it exited.
  - file: `src/http.ts` (`createServer(async (req, res) => { ... })`; `new URL(req.url, ...)` in the `/mcp` branch).
- **Suggested Fix**: Wrap the whole request listener in `try`/`catch` that answers 400 or 500 and logs the error class only. Parse the query against a fixed base (`new URL(req.url, 'http://localhost')`). Add `.catch()` to `connect()` and `handlePostMessage()`, and an `unhandledRejection` handler that logs and keeps serving. Add a transport test that sends a malformed `Host` and then checks `/healthz`.
- **Merged from**: HT-1

#### H-3: A publish from a clean checkout would upload a tarball containing only `package.json`, because no build step runs before pack or publish
- **Area**: Publish Readiness
- **Location**: `packages/mcp-fhir-server/package.json:4-9` (`main`, `bin`), `:30-32` (`files: ["dist/**/*"]`); `packages/mcp-fhir-server/dist` (absent)
- **Confidence**: Verified for the current state; the effect after a build is covered by M-1
- **Description**: `dist/` is gitignored and absent, and the package has no `prepack`, `prepare` or `prepublishOnly` script. `npm pack` and `npm publish` therefore ship one file and npm warns that the `bin` target is missing. npm versions are immutable, and `server.json` pins the version, so a bad first publish cannot be repaired in place.
- **Evidence**:
  - command_output: `npm pack --dry-run -w @fhir-mcp/server` listed `package.json` only (`total files: 1`).
  - command_output: `npm publish --dry-run -w @fhir-mcp/server` printed `No bin file found at dist/index.js`.
  - file: `Test-Path packages\mcp-fhir-server\dist` returned `False`; grep: no `prepack`, `prepublish` or `npm publish` under `.github/`.
- **Suggested Fix**: Add `"prepublishOnly": "npm run build"` (or `prepack`) and make the release job run build, test and a pack check before publish (H-14). Re-run `npm pack --dry-run` after a build and confirm `dist/index.js` is listed.
- **Merged from**: PR-3

#### H-4: The repository URL in the root `package.json` is a placeholder
- **Area**: Publish Readiness
- **Location**: `package.json:30-33` (`repository.url`)
- **Confidence**: Verified
- **Description**: The value is `https://github.com/yourusername/FHIR-MCP.git`; the real remote is `https://github.com/xSoVx/fhir-mcp`. The registry `server.json` `repository.url` and the npm metadata must point at the real repository. The root package is private, so npm itself is unaffected. This is the only placeholder `repository.url` across the `package.json` files outside `node_modules`.
- **Evidence**:
  - file: `package.json:30-33`.
  - command_output: `git remote -v` shows `origin` at `https://github.com/xSoVx/fhir-mcp`.
- **Suggested Fix**: Set `"repository": { "type": "git", "url": "git+https://github.com/xSoVx/fhir-mcp.git" }` in the root file and add the same, with `directory`, to the server package (M-2).
- **Merged from**: PR-5

#### H-5: `@modelcontextprotocol/sdk@^0.5.0` is far behind the current SDK, speaks only protocol `2024-11-05`, and carries two high advisories
- **Area**: Dependencies & Build
- **Location**: `packages/mcp-fhir-server/package.json` (`dependencies`); `src/index.ts` and `src/http.ts:6` (`SSEServerTransport`)
- **Confidence**: Verified for versions and advisories; the registry impact is Inferred
- **Description**: For a `0.x` version `^0.5.0` allows only `0.5.x`, so it can never pick up a newer release. The installed SDK is `0.5.0`; `npm view` reports `1.32.2`. The fetched registry docs state no minimum SDK version, so whether the registry rejects an old SDK is Unverified; the practical risk is client compatibility. Two advisories cover the installed range (`<=1.31.0`): DNS rebinding protection not enabled by default (GHSA-w48q-cv73-mx4w, relevant to H-1) and cross-origin redirects forwarding custom headers in client transports (GHSA-6prh-2h8m-c8cw, probably not reachable because the server uses no SDK client transport; client code was not searched).
- **Evidence**:
  - command_output: installed package version `0.5.0`; `LATEST_PROTOCOL_VERSION = "2024-11-05"` in the temp copy's `dist/types.js`; `npm view @modelcontextprotocol/sdk version` printed `1.32.2`.
  - command_output: `npm audit --omit=dev --registry=https://registry.npmjs.org` lists `@modelcontextprotocol/sdk <=1.31.0`, high, fix `1.32.2`, breaking.
  - doc_reference: https://modelcontextprotocol.io/registry/quickstart (schema dated `2025-12-11`; no SDK minimum stated).
- **Suggested Fix**: Upgrade to the current 1.x SDK in a separate change and re-run the suite; adapt `index.ts` and `http.ts` (server construction, transports, zod major, see H-6); move the HTTP transport to the SDK's current transport with host and origin validation. Do this before the first publish because the npm version is immutable and `server.json` pins it.
- **Merged from**: DB-1

#### H-6: The production dependency tree of `@fhir-mcp/server` has 6 high and 2 moderate advisories; two fixes need a breaking upgrade
- **Area**: Dependencies & Build
- **Location**: `packages/mcp-fhir-server/package.json` (`dependencies`); `package-lock.json`
- **Confidence**: Verified for advisories and tree membership; exploitability is Inferred
- **Description**: `npm audit --omit=dev` on npmjs reports 16 vulnerabilities across the workspace (1 critical, 11 high, 4 moderate). In the published package's tree: high for `@modelcontextprotocol/sdk` (H-5), `axios` 1.12.0 (about 30 advisories incl. NO_PROXY SSRF bypasses, header injection, size-limit bypasses), `joi` 17.13.3, `form-data`, `ws` 8.18.3 (via `isomorphic-dompurify` then `jsdom`) and `zod` 3.25.76 (the audit offers only breaking `4.6.7`); moderate for `dompurify` and `follow-redirects`. The `dompurify` advisories concern hook and in-place modes, which this code does not use (it calls DOMPurify only with `ALLOWED_TAGS: []`). Most fixes are a non-breaking `npm audit fix` (the lockfile resolves axios to 1.12.0 although the range is `^1.6.0`). `proxy-addr` (the single critical) and the Express chain are not in the server's tree (B-5's package, see M-9). Plain `npm audit` fails on this machine because `registry.npmmirror.com` has no audit endpoint.
- **Evidence**:
  - command_output: `npm audit --omit=dev --registry=https://registry.npmjs.org`: `16 vulnerabilities (4 moderate, 11 high, 1 critical)`; entries for `axios 1.0.0 - 1.19.0`, `joi <=17.13.8`, `form-data 4.0.0 - 4.0.5`, `ws 8.0.0 - 8.20.1`, `zod <4.6.6`, `dompurify <=3.4.16`, `follow-redirects <=1.15.11`.
  - command_output: `npm ls ws -w @fhir-mcp/server --omit=dev --all`: `isomorphic-dompurify@2.26.0 -> jsdom@26.1.0 -> ws@8.18.3`; `proxy-addr`, `express`, `qs`, `validator` not in the server's tree.
- **Suggested Fix**: Run `npm audit fix` as a separate, reviewed lockfile change. Plan the SDK and `zod` upgrades together (H-5). Add `npm audit --omit=dev --audit-level=high` to CI once clean (M-36). Re-run the audit on the real registry before release. `npm audit fix` was not run in this review.
- **Merged from**: DB-2

#### H-7: Masking gaps on IDENTIFIABLE resources: free-text strings, Identifier elements not named `identifier`, and identifier-only References are returned as sent
- **Area**: PHI Protection
- **Location**: `src/security/phi-masking-engine.ts:125` (`FREE_TEXT_ELEMENTS`), `:371-421` (`scrubFreeText`); `src/types/phi-types.ts` (`GLOBAL_IDENTIFIER_MASKING_RULES`, `GLOBAL_FREE_TEXT_MASKING_RULES`, `GLOBAL_REFERENCE_MASKING_RULES`)
- **Confidence**: Verified by probe
- **Description**: The structural passes key on a fixed set of element names (`text`, `description`, `title`, `comment`), a top-level `identifier` and a string `reference`. The probe, for an authorised caller in `safe` mode, left markers in: `Observation.valueString` (also under `component[]`), `ServiceRequest.patientInstruction`, `MedicationRequest.dosageInstruction[].patientInstruction`, `ServiceRequest.requisition` and `MedicationRequest.groupIdentifier` (Identifier-typed elements under other names), and `ServiceRequest.requester.identifier` and `basedOn[].identifier` (References with only a logical `identifier`). `Observation.performer[].identifier` was masked only because that name is listed per type. These can carry a name, a national ID or an HMO number depending on the source. High, not Blocker: the recipient is an authorised caller.
- **Evidence**:
  - test_result: probe, synthetic markers, clinician with `patient:read`: markers present for `valueString`, component `valueString`, `patientInstruction`, `requisition`, `requester.identifier`, `basedOn.identifier`, `groupIdentifier`; absent for `performer.identifier` and `dosageInstruction.text`.
  - file: `src/security/phi-masking-engine.ts:125` (four-name set); `src/types/phi-types.ts` (`GLOBAL_IDENTIFIER_MASKING_RULES = [{ field: 'identifier', ... }]` only).
- **Suggested Fix**: Add a structural Identifier pass (object with `value` plus `system`, `use` or `type`, at any depth, outside a Coding). Strip `identifier` and `display` from any Reference without a `reference` string. Treat every string `value[x]` and `patientInstruction`, `conclusion`, `summary`, `notes` as free text, or default to removing all unlisted primitive strings on IDENTIFIABLE resources. Turn the probe cases into golden tests.
- **Merged from**: PHI-2

#### H-8: `PHI_MODE=trusted` switches the whole masking and authorization engine off, with no startup warning and no description in the security docs
- **Area**: PHI Protection
- **Location**: `src/security/phi-guard.ts:79-80` (`engineEnabled = mode !== 'trusted'`); `src/security/phi-authorization-engine.ts:375-378`; `src/index.ts:178-183`, `src/http.ts:259-263`; `README.md:345`; `docs/QUICKSTART.md:93,111`
- **Confidence**: Verified for behaviour; severity is Inferred (operator opt-in)
- **Description**: In `trusted` mode `decide()` returns `allow-bypass` for every resource before looking at the caller or the PHI level. The probe returned the raw `Patient` (name, birth date, primitive-element extension) and a RESTRICTED `Coverage` (subscriber id) for a caller with no identity and for a clinician. Only the tool-layer identity gate remains, and it checks no scope. Startup prints `PHI Protection Mode: trusted` and nothing else. `docs/SECURITY.md` does not mention `trusted`; the README says only "`safe` or `trusted`". A registry user reading a `server.json` variable description could not learn that one value removes all PHI protection.
- **Evidence**:
  - test_result: probe, `trusted` mode: `Patient` name, birth-date year and `_birthDate` extension present for clinician and `null` user; `Coverage.subscriberId` present for both.
  - grep: `trusted` absent from `docs/SECURITY.md`; in README only at `:345`.
- **Suggested Fix**: Document exactly what `trusted` does in README and `docs/SECURITY.md`; print a stderr warning and write an audit record at startup; require a second acknowledgement variable or remove the mode from the published package. In `server.json` describe the variable as "`safe` (default) masks PHI; `trusted` disables masking" and do not offer `trusted` as an example value.
- **Merged from**: PHI-3

#### H-9: Success-path audit records for writes and searches carry no user, and `traceId` is minted per record, so a write cannot be tied to its caller
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/audit-logger.ts:325-342` (`logFhirOperation` has no `userId`), `:281-282`, `:427-430` (`generateTraceId` inside `log()`); `src/tools/fhir-tools.ts:308-313`, `:373`, `:418`, `:474`
- **Confidence**: Verified
- **Description**: `fhir.create` and `fhir.update` write a `security.security_check_passed` record (has `userId`, no resource id, session `create-<timestamp>`) and a `fhir.create` or `fhir.update` record (hashed resource id, no user, no session). The code comment calls `traceId` the join key, but it is generated inside `log()` and differs on every record, so the only link is timestamp proximity. PHI reads are attributable because the engine writes its own per-resource record, but writes never reach the engine (B-4). Search success records carry `resultCount` but no resource ids. Requirement 5.2 asks whether the trail can reconstruct who did what; for the highest-risk operation it cannot.
- **Evidence**:
  - file: `src/security/audit-logger.ts:325-342` (`this.log({ operation, resourceType, resourceId, success, error, metadata })`, no user), `:281-282`, `:427-430`.
  - file: `src/tools/fhir-tools.ts:418`, `:474` (`logFhirOperation('create', ..., created.id, true)` and the update equivalent); `src/security/security-middleware.ts` `auditSecurityEvent`.
  - grep: all `logFhirOperation(` callers in `src/` use the six-argument form.
- **Suggested Fix**: Add `userId` and `sessionId` to `logFhirOperation` and `logTerminologyOperation`; create one `traceId` per request in the handler and pass it through the middleware, guard and logger; add the principal and hashed resource id to write records. Test that a create and an update with a principal yield records sharing one `traceId` and `userId`.
- **Merged from**: AU-1

#### H-10: The validation cache is unbounded, never cleared in production, and keeps every request body, including written FHIR resources, in memory
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/input-validator.ts:41`, `:147-160` (`validateApiInput`), `:329-364`, `:567-571` (`clearCache`); `src/security/security-middleware.ts:518-519` (`reset`, only caller of `clearCache`)
- **Confidence**: Verified for the code; rate and size are Inferred
- **Description**: The key is `operation:JSON.stringify(args)` and the stored `ValidationResult` includes `sanitizedData: args`, the full request. Nothing evicts it and no production code calls `reset()`. Memory grows with distinct requests; the limiter that should slow this is bypassed by anonymous callers (M-18); a patient resource written through `fhir.create` or `fhir.update` stays in the heap in clear after the request, which contradicts the masking engine's bounded two-hour cache (see M-12); a heap or crash dump exposes it; and the key build is an extra full serialisation before any size check. Rated High, not Blocker: the data stays inside the process.
- **Evidence**:
  - file: `src/security/input-validator.ts:41` (`private validationCache = new Map<string, ValidationResult>()`), `:157` (`this.validationCache.set(cacheKey, result)`).
  - grep: `clearCache(` callers outside tests: `SecurityMiddleware.reset` only; `.reset(` has no production caller.
- **Suggested Fix**: Delete the cache (validation is cheap next to the upstream call) or bound it by size and TTL with a short digest as key, and never cache a result that holds the caller's resource.
- **Merged from**: IV-1

#### H-11: Bridge rate limits and the IP block list are bypassable, and one shared store mis-counts every limiter
- **Area**: Providers & Transport
- **Location**: `packages/examples/http-bridge/src/security/rate-limiting.ts` (`generateKey`, single `rateLimitStore`, fixed 15-minute window); `packages/examples/http-bridge/src/index.ts` (`app.set('trust proxy', 1)`)
- **Confidence**: Verified by probe
- **Description**: The key is the raw `X-API-Key` or `Authorization` value, so a new value is a new bucket, and raw header values are held as map keys. `trust proxy` is set to 1 unconditionally, so with no proxy in front `req.ip` is whatever the client puts in `X-Forwarded-For`. All three limiters share one store, so a FHIR request is counted twice and the write limit's one-hour window is 15 minutes in practice. `proxy-addr` carries a critical advisory (M-9).
- **Evidence**:
  - test_result: 120 calls with a different `X-API-Key` each: 0 responses with status 429; 120 calls with rotating `X-Forwarded-For`: 0 limited; after five bad requests one forwarded address was blocked, a new one got 200; with one fixed key the first 429 came at request 26 although `fhirRateLimit` allows 50.
  - file: `rate-limiting.ts` (`const windowMs = 15 * 60 * 1000` in `increment`; one store passed to three limiters).
- **Suggested Fix**: Key limits on authenticated identity (B-5) or the socket address; set `trust proxy` only from configuration naming the proxy; use the library's per-limiter `MemoryStore` or a store that honours `windowMs` and a prefix; hash header values before using them as keys; refresh the lockfile for `proxy-addr`.
- **Merged from**: BR-2

#### H-12: The build is green but the default quality gate is red: 8 tests fail and the coverage threshold fails
- **Area**: Tests & CI
- **Location**: `packages/mcp-fhir-server/jest.config.js:35-42`; `packages/mcp-fhir-server/test-baseline.json`; `src/tests/phi-protection.test.ts`; `src/tests/security-integration.test.ts`
- **Confidence**: Verified
- **Description**: `npm test` and `npm run test:coverage` exit 1 on a clean install. A separate `test:gate` treats the 8 failures as known and passes. Four of the failing security-integration tests align with defects found in review (rate limiter does not block, sanitiser leaves a rejected substring, header risk level); the three PHI failures come from an open policy question about the logical `id` on non-patient resources (L-9). Likely real defects, not only stale expectations (Inferred; the tests were not stepped through). The 80 percent threshold is not met (62.65 to 63.75), so `test:coverage` can never pass. README and `docs/SECURITY.md` quote "250 of 258"; the run shows 269 of 277. Failure names were paired to the baseline by count and "0 regressions", not by name.
- **Evidence**:
  - test_result: `npm test -w @fhir-mcp/server`: `Test Suites: 2 failed, 14 passed, 16 total`; `Tests: 8 failed, 269 passed, 277 total`.
  - test_result: `npm run test:gate`: `269/277 passed, 8 known failure(s), 0 regressions`.
  - command_output: `npm run test:coverage`: statements 62.65, branches 55.55, lines 63.54, functions 63.75 against 80.
  - file: `packages/mcp-fhir-server/test-baseline.json` (owners "STILL OPEN" and "unassigned").
- **Suggested Fix**: Triage the 8: fix the code where the test is right, decide the Organization policy, empty `knownFailures`, and make CI run plain `npm test`. Set coverage thresholds per directory or file to levels the suite meets and raise them as tests land. Update or drop the test counts in the docs.
- **Merged from**: T-1

#### H-13: Security-critical paths have no tests: identity, write handlers, providers, `http.ts`, terminology tools and the real tool-layer response path
- **Area**: Tests & CI
- **Location**: `src/security/identity.ts`; `src/tools/fhir-tools.ts`; `src/tools/terminology-tools.ts`; `src/providers/*.ts`; `src/http.ts`; `src/tests/` (absence)
- **Confidence**: Verified for absence; consequences are Inferred
- **Description**: Coverage run (statements): `identity.ts` 16.66 and 0 branches, `fhir-tools.ts` 29, `terminology-tools.ts` 0, both providers 0, `http.ts` 0, `rate-limiter.ts` 51.4 (branches 33.82), `phi-guard.ts` 54.73, `input-validator.ts` 65.51. Only PHI classifier, masking and authorization engines are strong (84 to 96). No test references `TerminologyTools` or the providers; `FhirTools` appears in one test with fakes for the middleware, guard and provider. No test covers a NONE-level carrier (B-3), per-caller identity binding, write authorization (B-4), path building, redirects, size limits (M-27) or the HTTP transport (H-1, H-2). `phi-identifier-masking.test.ts` states that NONE never reaches the masking engine at runtime, the assumption B-3 shows to be wrong. Nothing enforces "every response path is masked" (Requirement 4.3). Rated High, one level below the finding it guards.
- **Evidence**:
  - command_output: per-file coverage table from `npm run test:coverage`; import search over `src/tests/**/*.ts` finds no test importing `identity`, `terminology-tools`, `fhir-provider` or `terminology-provider`.
  - grep: `TerminologyTools|handleExpand|terminology-tools` in `src/tests`: 0 files; `FhirTools|handleRead|handleSearch|tools/fhir-tools`: 1 file (`phi-fail-closed.test.ts`).
  - file: `src/tests/phi-identifier-masking.test.ts:131-146`; `jest.config.js:23-28` (`index.ts` excluded from coverage).
- **Suggested Fix**: Add, in order: (1) `http.ts` over a loopback port (auth on/off, bad `Host`, session reuse); (2) identity and `fhir.create`/`fhir.update` (scope required, type allowlist, segment encoding); (3) providers against a stub server (redirect, oversized body, timeout, hostile ids); (4) a response-path suite with the real `PhiGuard`, `SecurityMiddleware` and `AuditLogger` that plants the canary in NONE-level carriers, a `terminology.expand` reply and a search with `total` and `next`, asserting absence in the reply and the audit output (these fail until B-3 is fixed, which is the intent); (5) rate-limiter key and block behaviour; (6) terminology error replies. Add per-file thresholds for `src/security/**` and `src/http.ts`.
- **Merged from**: T-2, FX-2, PV-8, AI-9

#### H-14: No workflow publishes to npm or to the MCP Registry
- **Area**: Tests & CI
- **Location**: `.github/workflows/release.yml` (whole file); `.github/workflows/ci.yml`
- **Confidence**: Verified for the file content; consequence Inferred
- **Description**: `release.yml` runs on `v*` tags, builds, runs one smoke script, creates a GitHub Release and uploads an artifact. It has no `npm publish`, no npm token reference, no `mcp-publisher` step and no `server.json` validation. Publication would be manual from a maintainer machine, which pass 1 showed points at a mirror (M-3) and runs no build (H-3). High, not Blocker: manual publication works once B-1 and B-2 are fixed.
- **Evidence**:
  - file: `.github/workflows/release.yml:1-90`: steps are checkout, setup-node, `npm ci`, `npm run build`, `node test-basic-functionality.js`, version extraction, changelog, `actions/create-release@v1`, `actions/upload-artifact@v3`.
  - grep: `permissions|NPM|provenance|audit|server.json|mcp-publisher|concurrency|environment` over `.github/workflows/*.yml` matched no step.
  - doc_reference: https://modelcontextprotocol.io/registry/github-actions.md.
- **Suggested Fix**: Add a publish job triggered by the version tag: checkout the tag, `npm ci`, typecheck, build, `test:gate`, `npm publish -w @fhir-mcp/server --access public` with `NODE_AUTH_TOKEN` from a protected environment secret, then a version-pinned `mcp-publisher` verified with its Sigstore bundle, `mcp-publisher validate`, `login github-oidc`, `publish`. Needs `permissions: id-token: write` and `contents: read`. Add a pull-request dry-run job (`npm pack --dry-run`, `mcp-publisher validate`).
- **Merged from**: CI-1

#### H-15: The release workflow does not run the project's test gate, typecheck or lint, and does not depend on CI
- **Area**: Tests & CI
- **Location**: `.github/workflows/release.yml:24-31`; compare `.github/workflows/ci.yml:53-61`
- **Confidence**: Verified for the file content; effect Inferred
- **Description**: CI runs typecheck, test typecheck, build, lint and `test:gate`. Release runs only `npm ci`, `npm run build` and `node test-basic-functionality.js`, which calls the public servers `hapi.fhir.org` and `tx.fhir.org`. A release can fail on a network outage and passes without the golden corpus, PHI canary or authorization tests. No `needs:` link ties release to CI, so a tag on a commit that failed CI still releases. For a package whose purpose is PHI protection, skipping the canary is the serious half.
- **Evidence**:
  - file: `.github/workflows/release.yml:24-31`; `.github/workflows/ci.yml:53-61` (comment that the smoke step "is NOT the project's test gate").
  - file: `test-basic-functionality.js:20-21` (two public base URLs).
  - test_result: `test:gate` exit 0, plain `npm test` exit 1 (H-12).
- **Suggested Fix**: Run typecheck, test typecheck, lint and `test:gate` in the release workflow (or call `ci.yml` via `workflow_call` with `needs:`). Drop the network smoke script from the release path.
- **Merged from**: CI-2


### Medium

#### M-1: After a build the tarball would include test fixtures, declaration files and source maps
- **Area**: Publish Readiness
- **Location**: `packages/mcp-fhir-server/package.json:30-32` (`files`); `packages/mcp-fhir-server/tsconfig.json`; root `tsconfig.json`; `src/tests/fixtures/`, `src/tests/lane-e-phi-canary-fixture.ts`
- **Confidence**: Verified
- **Description**: In a clean copy the build writes 100 files and the pack dry-run lists 101 (161.1 kB packed). Besides runtime code it includes 16 files under `dist/tests/` built from `canary.ts`, `masking-harness.ts`, `phi-harness.ts` and `lane-e-phi-canary-fixture.ts` (the root `exclude` drops only `*.test.ts`), plus `.d.ts`, `.d.ts.map` and `.js.map` files whose maps point to `../src`, which is not shipped. The fixtures are importable by consumers but wired to no entry point. Their content has no PHI exposure (FX-1 passing check). Comments also ship because no `removeComments` is set (M-15).
- **Evidence**:
  - command_output: `npm ci --ignore-scripts` and `npm run build -w @fhir-mcp/server` exit 0 in the temp copy; `npm pack --dry-run -w @fhir-mcp/server`: `total files: 101`, entries `dist/tests/fixtures/canary.js`, `masking-harness.js`, `phi-harness.js`, `dist/tests/lane-e-phi-canary-fixture.js` and their `.d.ts` and map files.
  - file: `packages/mcp-fhir-server/tsconfig.json` (`include: ["src/**/*"]`).
- **Suggested Fix**: Use a `tsconfig.build.json` that excludes `src/tests/**` and `src/test-http-integration.js`; add `!dist/tests` and `!dist/**/*.map` to `files`; keep `.d.ts` only if the package is meant to be imported. Re-run `npm pack --dry-run` and confirm only runtime modules and `package.json` are listed. Document `npm ci && npm run build` as the first contributor step.
- **Merged from**: PR-4, DB-7

#### M-2: `@fhir-mcp/server` `package.json` is missing `license`, `repository`, `publishConfig`, `keywords` and `engines`
- **Area**: Publish Readiness
- **Location**: `packages/mcp-fhir-server/package.json` (whole file)
- **Confidence**: Verified for absence
- **Description**: The root has `license: MIT`, `repository`, `keywords` and `engines.node >=18`, but npm does not inherit workspace-root metadata when publishing a member, so the package page would show no license or repository. Scoped packages publish as restricted by default, so `npm publish` fails without `--access public` (Inferred from npm behaviour; the dry-run does not test access). `publishConfig` also pins the registry (M-3).
- **Evidence**:
  - file: `packages/mcp-fhir-server/package.json` (keys listed under B-2); `package.json:25-45` (root metadata).
  - doc_reference: https://modelcontextprotocol.io/registry/quickstart (`npm publish --access public` for scoped packages).
- **Suggested Fix**: Add `"license": "MIT"`, `"repository": { "type": "git", "url": "git+https://github.com/xSoVx/fhir-mcp.git", "directory": "packages/mcp-fhir-server" }`, `"publishConfig": { "access": "public", "registry": "https://registry.npmjs.org/" }`, `"keywords": ["fhir", "mcp", "healthcare", "hl7", "model-context-protocol"]`, `"engines": { "node": ">=18" }` (revisit with L-6); `homepage` and `bugs` optional.
- **Merged from**: PR-6

#### M-3: The local npm configuration sends publishes to `registry.npmmirror.com`, not the public npm registry
- **Area**: Publish Readiness
- **Location**: user-level npm config on the review machine; `packages/mcp-fhir-server/package.json` (no `publishConfig`)
- **Confidence**: Verified for this environment; other machines are Inferred
- **Description**: `npm publish --dry-run` reported "Publishing to https://registry.npmmirror.com". The MCP Registry supports only packages on `https://registry.npmjs.org`. A maintainer with the same config would publish to a mirror and the registry would not find the package.
- **Evidence**:
  - command_output: `npm config get registry` printed `https://registry.npmmirror.com`; dry-run line `Publishing to https://registry.npmmirror.com with tag latest and default access (dry-run)`.
  - doc_reference: https://modelcontextprotocol.io/registry/package-types.md.
- **Suggested Fix**: Add `publishConfig.registry` (M-2) and publish from a clean CI runner (H-14).
- **Merged from**: PR-7

#### M-4: Ownership of the `@fhir-mcp` npm scope is not confirmed
- **Area**: Publish Readiness
- **Location**: npm registry (`@fhir-mcp/server`)
- **Confidence**: Unverified
- **Description**: `npm view` returned E404 for the package and for a random name in the scope. E404 is returned for a missing scope and for one the caller cannot see, so it shows neither existence nor owner. If the publisher does not own the scope, `npm publish` fails and the `server.json` identifier cannot be used.
- **Evidence**:
  - command_output: `npm view @fhir-mcp/server --registry=https://registry.npmjs.org` returned `E404`.
- **Suggested Fix**: Confirm the `fhir-mcp` npm org or user exists and the publishing account has publish rights, or rename to a scope the maintainer owns and change `identifier` in `server.json`.
- **Merged from**: PR-8

#### M-5: `@fhir-mcp/server` has no `README.md` or `LICENSE` in its own directory
- **Area**: Docs & Licensing
- **Location**: `packages/mcp-fhir-server/` (directory root)
- **Confidence**: Verified
- **Description**: npm packs README and LICENSE from the package directory only. The directory holds `jest.config.js`, `jest.setup.js`, `package.json`, `scripts`, `src`, `test-baseline.json`, `tsconfig.json`, `tsconfig.test.json`. With no `license` field either (M-2), the tarball declares no license anywhere. The root `README.md` and MIT `LICENSE` exist but are not shipped. A README is not a registry requirement for npm packages (the `mcp-name:` README line is for PyPI, NuGet and Cargo), so this is a quality and licensing issue, not a publish blocker.
- **Evidence**:
  - file: directory listing of `packages/mcp-fhir-server`; root `LICENSE` and `README.md` exist; root `README.md:466` states MIT.
  - doc_reference: https://modelcontextprotocol.io/registry/package-types.md.
- **Suggested Fix**: Add a package `README.md` (install, `npx` and `bin` usage, environment variable table, identity requirement for PHI reads, link to `docs/SECURITY.md`) and copy the MIT `LICENSE` into the package. Confirm both in `npm pack --dry-run`.
- **Merged from**: DL-1

#### M-6: Three different version numbers, and `CHANGELOG.md` has no entry for the package version `1.0.0`, which also leaves release notes empty
- **Area**: Docs & Licensing
- **Location**: `packages/mcp-fhir-server/package.json:3`; `src/index.ts:120-121`, `:234`; `src/http.ts:148-150`; `CHANGELOG.md:8`, `:89`; `.github/workflows/release.yml:38-46`
- **Confidence**: Verified for the strings; the empty release body is Inferred (the `sed` was not run)
- **Description**: `package.json` says `1.0.0`; the MCP `initialize` handshake and an audit record say `0.1.0`; the changelog has `[Unreleased]` and `[0.1.0] - 2025-01-12` but no `[1.0.0]`. `server.json` must use the npm version (R-5), so clients would see `1.0.0` in the registry while the server announces `0.1.0`. The release workflow extracts notes with `sed -n "/## \[$VERSION\]/,/## \[/p"`, which matches nothing for `v1.0.0`, so the release body would carry an empty changelog; the `EOF` delimiter written to `$GITHUB_OUTPUT` is also fragile.
- **Evidence**:
  - file: `src/index.ts:120-121` (`name: 'fhir-mcp'`, `version: '0.1.0'`), `src/http.ts:149`; `package.json:3`.
  - file: `CHANGELOG.md` has only `## [Unreleased]` (line 8) and `## [0.1.0] - 2025-01-12` (line 89); `release.yml:41-45`.
- **Suggested Fix**: Pick one version; read it from `package.json` in `index.ts` and `http.ts`; move the Unreleased notes under a dated heading for that version; use that string in `server.json`. Make the release step fail on empty notes and use a random `$GITHUB_OUTPUT` delimiter or `body_path`.
- **Merged from**: DL-2, CI-4

#### M-7: `docs/SECURITY.md` headings say FIXED but the section bodies say "Status: open"
- **Area**: Docs & Licensing
- **Location**: `docs/SECURITY.md:194-195`, `:216-217`, `:236-237`
- **Confidence**: Verified
- **Description**: Issues 1, 2 and 3 end in "- FIXED" but their first body line reads "Status: open". `CHANGELOG.md` and the README say they are fixed. A reader cannot tell whether the audit-hash, free-text and log-injection issues are closed, in the document registry users are most likely to read for PHI risk. Whether the fixes are complete is assessed in M-13 and M-14.
- **Evidence**:
  - file: `docs/SECURITY.md:194` heading `### 1. ... - FIXED`, `:195` `**Severity: high. Status: open.**`; same pattern at `:216-217`, `:236-237`.
  - file: `CHANGELOG.md` section "Fixed after the live audit".
- **Suggested Fix**: Change the three status lines to "Status: fixed" with a short note of the lane or commit; keep "undecided" for issue 4.
- **Merged from**: DL-3

#### M-8: `AUDIT_HASH_KEY` is read but not documented, and a bad value fails only at the first audited resource id
- **Area**: Docs & Licensing
- **Location**: `src/security/audit-logger.ts:183-220` (read at `:199`); `README.md:340-353`; `src/index.ts:217-220`
- **Confidence**: Verified
- **Description**: The variable controls whether `resourceIdHash` values are stable across restarts. Unset means a random per-process key; a value under 32 bytes throws. No doc mentions it (the only match in the repository is the source file), so an operator who needs a reviewable trail cannot learn how, and `server.json` would omit it unless added by hand. The throw is lazy: the key resolves on the first record with a resource id, so the server starts, then every PHI read is denied with a generic reason and the cause shows only as an error class in the audit stream. This fails closed, so the cost is operability.
- **Evidence**:
  - file: `src/security/audit-logger.ts:199` (`process.env.AUDIT_HASH_KEY`), `:208-212` (length check); `resolveAuditHashKey()` called only from `hashIdentifier`.
  - grep: `AUDIT_HASH_KEY` across `*.md`, `*.yml`, `*.json`, `*.ts`: only `audit-logger.ts`.
- **Suggested Fix**: Document it (minimum 32 bytes, hex or base64, default random per process) in README and `docs/SECURITY.md`, list it in `server.json` with `isSecret: true`, and call `resolveAuditHashKey()` in the `AuditLogger` constructor when audit is enabled so a bad key is a startup error.
- **Merged from**: DL-5, AU-5

#### M-9: The `http-bridge` example depends on a vulnerable Express chain, including one critical advisory
- **Area**: Dependencies & Build
- **Location**: `packages/examples/http-bridge/package.json` (`express ^4.18.2`, `express-validator ^7.0.1`); `package-lock.json`
- **Confidence**: Verified for advisories; impact Inferred
- **Description**: Not in the `@fhir-mcp/server` tarball, but a workspace member that shows up in the root audit. `proxy-addr` (critical, IP spoofing through trusted-proxy evaluation), `body-parser` (high), `path-to-regexp` (high ReDoS), `qs` (moderate), `validator` (high, via `express-validator`). The `proxy-addr` issue weakens IP limits, and the bridge sets `trust proxy` unconditionally (H-11).
- **Evidence**:
  - command_output: `npm audit --omit=dev --registry=https://registry.npmjs.org`: `proxy-addr 1.1.0 - 2.0.7` (critical), `body-parser <=1.20.8`, `path-to-regexp <0.1.13`, `qs <=6.16.0`, `validator <=13.15.20`, each with a non-breaking fix.
  - command_output: `npm ls` shows these absent from the server's tree.
- **Suggested Fix**: Refresh the lockfile with `npm audit fix`, pin a patched `express` 4.x, state in the bridge README that it is an example, and consider a separate lockfile or removing it from the default workspace.
- **Merged from**: DB-3

#### M-10: `start:http` uses POSIX `VAR=value cmd` syntax and fails on Windows
- **Area**: Dependencies & Build
- **Location**: `packages/mcp-fhir-server/package.json:14` (`start:http`), `:20` (`test:http`); `src/test-http-integration.js:249-252`
- **Confidence**: Verified
- **Description**: `MCP_TRANSPORT=http PORT=8080 node dist/http.js` fails under `cmd.exe`. `src/http.ts:366` starts HTTP only when `MCP_TRANSPORT` equals `http`, so without the variable it would run stdio. Docs already say it breaks on PowerShell. The task text names `test:http` too, but it is `node src/test-http-integration.js` with no inline assignment (Verified); its problems are different: it needs a prior build and runs `npm install eventsource node-fetch` at runtime (line 252), which would change `package.json` and the lockfile from a workspace. Workflows run on `ubuntu-latest`, so only developers are affected.
- **Evidence**:
  - command_output: `npm run start:http -w @fhir-mcp/server` on Windows (temp copy): `'MCP_TRANSPORT' is not recognized as an internal or external command`, exit 1.
  - file: `package.json:14`, `:20`; `src/test-http-integration.js:26-27`, `:249-252`.
- **Suggested Fix**: Use `cross-env MCP_TRANSPORT=http PORT=8080 node dist/http.js` (pinned devDependency) or default `http.ts` to HTTP mode. For `test:http`, add `eventsource` and `node-fetch` as devDependencies and delete the runtime install.
- **Merged from**: DB-5

#### M-11: Search replies expose unmasked `total`, `suppressedCount` and the upstream `next` link
- **Area**: PHI Protection
- **Location**: `src/tools/fhir-tools.ts:298-307`
- **Confidence**: Verified for the fields; abuse Inferred
- **Description**: The reply copies `bundle.total` and the raw `next` link and adds `suppressedCount`, even when every entry is denied. A caller that passes the identity gate but lacks the scope for a RESTRICTED type still learns how many records match its criteria (a yes-or-no test for, say, a coverage record). The `next` URL discloses the internal FHIR base URL and any page token. Anonymous callers are stopped earlier for IDENTIFIABLE and RESTRICTED types.
- **Evidence**:
  - file: `src/tools/fhir-tools.ts:298` (`total: bundle.total`), `:300` (`suppressedCount`), `:305` (`nextPage: bundle.link?.find(...)?.url`).
- **Suggested Fix**: Return `total` only when no entry was suppressed (or drop it); drop `nextPage` or rewrite it to a server-side cursor; keep `suppressedCount` only for callers whose scope allows the type. Cover with a handler test (H-13).
- **Merged from**: PHI-5

#### M-12: The classification cache is unbounded and keyed with a 32-bit hash
- **Area**: PHI Protection
- **Location**: `src/security/phi-classifier.ts:25`, `:46-52`, `:81-85`, `:373-399`
- **Confidence**: Inferred
- **Description**: One entry per distinct resource (type, id and a 32-bit rolling hash of the JSON) with no eviction in a long-running HTTP process. A collision needs the same type and id and would apply another resource's `requiredMasking`; with the default `'remove'` policy the effect is limited to the PHI level and `identifiableFields`. Not run under load. Same class as H-10.
- **Evidence**:
  - file: `src/security/phi-classifier.ts:25` (plain `Map`), `:381-398` (`hashObject`, 32-bit), no `delete` outside `clearCache()`.
- **Suggested Fix**: Bound it (LRU with size and TTL as the masking engine does for `#hashCache`) or drop it, since classification is cheap next to the upstream call; use a stronger digest if it stays.
- **Merged from**: PHI-9

#### M-13: Ten catch blocks write raw `error.message` to the audit `error` field and echo it to the client, against the logger's own contract, and no test guards it
- **Area**: PHI Protection
- **Location**: `src/tools/fhir-tools.ts:204-208`, `:317-321`, `:378-382`, `:429-433`, `:485-489`; `src/tools/terminology-tools.ts:118-122`, `:143-147`, `:174-178`; `src/index.ts:174-181`; `src/http.ts:204-211`; `src/security/audit-logger.ts` (`log()`)
- **Confidence**: Verified for the code path; PHI reaching it is Inferred
- **Description**: `AuditLogger.log()` documents that `error` is a failure class and that producers pass `AuditLogger.errorClass(e)`; its only enforcement is a 200-character cut. The authorization engine and middleware follow the contract; the ten sites above pass `error.message`, and the same text is returned to the caller. Axios messages carry a status, timeout or network code (and the upstream host and port on connection failures, an internal-topology disclosure), not the response body; a `ZodError` message is a JSON dump of issues that can include received values (both Inferred from library behaviour, not run). A caller that puts a name or ID into a code or enum field would see it in the audit stream. No PHI path from upstream resource content was found, hence Medium. `docs/SECURITY.md:171` claims the class-only fix, which is true only for the authorization catch. No test reaches these catches: `errorClass` appears in no test file and only two `throw new Error(` statements exist in the tests.
- **Evidence**:
  - file: `src/tools/fhir-tools.ts:204-207` (`error instanceof Error ? error.message : 'Unknown error'` passed to `logFhirOperation`), same pattern at the other ranges.
  - file: `src/security/phi-authorization-engine.ts:340-360`, `src/security/security-middleware.ts:252-256` (use `AuditLogger.errorClass(error)`, the intended pattern).
  - grep: no `errorClass` in `src/tools/`, `src/index.ts`, `src/http.ts` or `src/tests/`.
- **Suggested Fix**: Pass `AuditLogger.errorClass(error)` in all ten catches; return a fixed client message per tool with at most an error class or HTTP status; make `log()` accept only `error` strings matching `/^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/`. Add tests that force each catch (provider rejects with a canary in the message, guard throws, engine throws, middleware throws, unknown tool name with a canary) and assert absence from reply and audit output; extend the structural guard to flag `.message` passed to `logFhirOperation`, `logTerminologyOperation` and `log({ ... error`.
- **Merged from**: PL-1, FX-4, PV-9

#### M-14: A caller-chosen tool name is written unbounded to the top-level `operation` and `error` of an audit record
- **Area**: PHI Protection
- **Location**: `src/index.ts:170-181`; `src/http.ts:203-211`; `src/security/audit-logger.ts` `log()`
- **Confidence**: Verified for the source; reachability Inferred
- **Description**: The dispatcher throws `Unknown tool: ${name}`, then logs `operation: name`. `log()` sanitises `metadata`, `resourceId`, `resourceType` and `error` but not top-level `operation`, so the name is written as sent with no length cap. `error` is capped at 200 characters. The MCP schema accepts any string as a tool name (Inferred, SDK not read). stdio has no caller authentication and HTTP has none when `AUTH_TOKEN` is unset (H-1). This is the channel the repository already closed for `resourceType` (`docs/SECURITY.md:240-243`). JSON escaping prevents line forgery; large records and PHI smuggling by an automated client remain. `userId` is bounded by the principal pattern and `sessionId` metadata is truncated, so only `operation` is open.
- **Evidence**:
  - file: `src/index.ts:173` (`throw new Error(\`Unknown tool: ${name}\`)`), `:176-180` (`operation: name`); `src/http.ts:203-209` identical.
  - file: `src/security/audit-logger.ts` `log()`: guarded fields are `metadata`, `resourceId`, `resourceType`, `error`.
- **Suggested Fix**: Constrain `operation` in `log()` to a bounded pattern (`/^[a-z_]+(\.[a-z_]+)*$/`, 64 characters) or the known tool list and log `(unknown_tool)` otherwise; do not echo the name in the thrown message; apply `boundString` to `userId` and `sessionId` as a floor. Test with a canary tool name.
- **Merged from**: PL-2

#### M-15: A 9-digit identifier and its hash prefix are recorded in a source comment that calls it a live patient id, and comments ship in the tarball
- **Area**: PHI Protection
- **Location**: `src/security/audit-logger.ts:129-131` (comment above `auditHashKey`; value not reproduced); `docs/SECURITY.md:231`; `packages/mcp-fhir-server/scripts/lane-h-e2e.mjs:133`
- **Confidence**: Verified for presence and for the check-digit result; whether it belongs to a real person is Unverified
- **Description**: The comment says a live patient id "was recovered from an audit line by direct comparison" and prints that id in `sha256('<id>')` next to its 16-character digest. `tsc` keeps comments (no `removeComments` in any `tsconfig`), so the compiled `dist/security/audit-logger.js` would carry it (Inferred; the built file was not re-inspected). The value fails the Israeli ID check-digit rule, so it is very probably not a real Israeli ID and may come from a public test server, but the comment says "live" and the changelog mentions a live run against a real FHIR server. If real, an identifier would be published to npm and cannot be recalled. `docs/SECURITY.md:231` holds a checksum-valid 9-digit value in an illustrative sentence (weak evidence either way). `lane-h-e2e.mjs:133` holds a fixed public-test-patient id and is not in the tarball.
- **Evidence**:
  - file: `src/security/audit-logger.ts:129-131` (comment text; value not reproduced here).
  - command_output: read-only scan of `*.ts`, `*.js`, `*.mjs`, `*.md`, `*.json` outside `node_modules`, `.git`, `dist`; check-digit result for `audit-logger.ts:131`: invalid; for `docs/SECURITY.md:231`: valid. Other 9-digit hits are the IL-Core canary or fail the checksum (FX-1).
  - grep: no `removeComments` in any `tsconfig*.json`.
- **Suggested Fix**: Replace the three values with the canary constant or an obviously synthetic value and keep the explanation. Ask the maintainer where the original came from; if it is a real identifier, remove it from git history before publishing. Enable `removeComments` for the build.
- **Merged from**: PL-4

#### M-16: Five of six golden cases run through the engine in `permissive` mode, which the shipped server cannot reach
- **Area**: PHI Protection
- **Location**: `src/tests/golden/{bundle-mixed,documentreference-attachment,observation-contained-patient,patient-identifiers,patient-narrative}/case.json`; `src/security/phi-guard.ts:19-31`; `src/tests/fixtures/masking-harness.ts`
- **Confidence**: Verified for the configuration; whether outputs differ is Inferred
- **Description**: `phi-guard.ts` maps both `safe` and `trusted` to engine `strict`, never `permissive`. Five snapshots still pin `permissive` through `maskViaEngine`; only `coverage-restricted` (`guard`, `safe`) records the production path. If a rule later becomes mode-dependent the corpus would keep passing while production changed. No golden case uses `user: none`, so the anonymous outcome is recorded nowhere, and no case plants the canary in a NONE-level carrier (B-3). Positive: each case calls `expectMaskingEngineRan`, and all six `expected.json` files show no canary leak.
- **Evidence**:
  - command_output: per-case summary from `case.json`: `bundle-mixed path=engine user=restricted mode=permissive`; four others `path=engine user=clinician mode=permissive`; `coverage-restricted path=guard user=restricted mode=safe`.
  - file: `src/security/phi-guard.ts:19-31`.
- **Suggested Fix**: Re-point the five cases at `path: guard`, `mode: safe` with the matching user, regenerate with `npm run golden:update -w @fhir-mcp/server` and read the diff; add anonymous-caller and NONE-level-carrier cases; update the golden-corpus and harness comments that still describe a "still-leaky" state (L-13).
- **Merged from**: FX-3

#### M-17: Authentication yields one shared service identity, so individual callers cannot be told apart in authorization or audit
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/http.ts` `authenticate()` (returns the configured principal for every verified token); `src/security/identity.ts` header section "WHAT THIS IS NOT"
- **Confidence**: Verified
- **Description**: Every caller holding `AUTH_TOKEN` runs as the principal from `MCP_SERVICE_PRINCIPAL_ID`, so "who accessed this" resolves to one id; rate limits keyed on `userId` are shared; scope is per process. `identity.ts` states the limitation and the README roadmap lists OAuth as unstarted, but the README still advertises Authorization Code with PKCE and client credentials (per `identity.ts`; not re-read in the README). A registry user could assume per-user authorization exists.
- **Evidence**:
  - file: `src/http.ts` `authenticate()` returns `{ allowed: true, principal: this.servicePrincipal }` for every verified token.
  - file: `src/security/identity.ts` header: "This is not an OAuth2 / SMART-on-FHIR authorization server".
- **Suggested Fix**: State in the README and registry description that the server runs as one service identity per deployment behind the caller's gateway; remove OAuth claims or implement token verification that builds a per-caller `User`; as a smaller step support several `AUTH_TOKEN` values mapped to distinct principals.
- **Merged from**: AI-3

#### M-18: The "session" used for compliance checks and rate limits is a timestamp string, so anonymous callers get a fresh bucket per call and their rate-limit state grows without bound
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/tools/fhir-tools.ts:221`, `:333`, `:394`, `:445`; `src/security/security-middleware.ts:288-291`; `src/security/rate-limiter.ts:41-43`, `:52`, `:63-84`, `:192-195`, `:202-231`, `:378`
- **Confidence**: Verified by probe for the mechanism; time to exhaustion is Inferred
- **Description**: Each handler invents `sessionId: '<op>-' + Date.now()`; the compliance check rejects only an empty value or `anonymous`. The rate-limit key is `userId || sessionId`, so with no principal every call has a new key and the caps never accumulate; the IP bucket needs `ipAddress`, which the tool layer never sets. Each such call adds one `requestCounts` entry (removed after the window) and one `suspiciousActivity` entry at score 10 that `cleanup()` never deletes (it removes only entries older than a day with score 0). The probe: 5000 anonymous calls with unique ids were all allowed; both maps held 5000 entries; after forcing everything stale, `cleanup()` removed all `requestCounts` entries and none of the `suspiciousActivity` entries. `fhir.capabilities` and the terminology tools skip the limiter (M-20). Audit `sessionId` metadata cannot correlate one client's calls. Principal-keyed callers reuse one key, so growth needs anonymous access (H-1).
- **Evidence**:
  - test_result: probe of `rate-limiter.ts` only: `anon 5000 unique-session calls: allowed 5000 denied 0`; `requestCounts size 5000 suspiciousActivity size 5000`; `distinct suspicion scores 10`; `after cleanup, everything expired: requestCounts 0 suspiciousActivity 5000`.
  - file: `src/tools/fhir-tools.ts:221` (`sessionId: 'search-' + Date.now()`); `src/security/rate-limiter.ts:63`, `:192-195`, `:378` (`data.lastActivity < dayAgo && data.score === 0`).
  - grep: `ipAddress|userAgent` in `src/tools/*.ts`: no match.
- **Suggested Fix**: Pass a stable per-connection id (the SSE `sessionId` and socket address) from `http.ts` to the tool layer and use it for the compliance check, rate-limit key, IP bucket and audit correlation; reject calls without one. Bound both maps with eviction, delete suspicion entries by age alone, decay scores by elapsed time, and `.unref()` the cleanup timer.
- **Merged from**: AI-5, RL-1

#### M-19: Scope names promise narrower access than they grant
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/identity.ts:80-87` (`SCOPE_GRANTS`)
- **Confidence**: Verified
- **Description**: `patient/*.read`, `user/*.read` and `system/*.read` all grant the same `patient:read`, which lets the principal read every IDENTIFIABLE resource the upstream returns. In SMART on FHIR `patient/` limits access to one patient's compartment. The code comment calls the table "intentionally coarse", but `patient/*.read` is the likeliest value for an operator wanting least privilege. The three write scopes grant a permission that nothing enforces (B-4).
- **Evidence**:
  - file: `src/security/identity.ts:80-87`: three read scopes mapped to one permission, three write scopes to one.
- **Suggested Fix**: Accept one local spelling per grant (for example `x-fhir-mcp/read`, `x-fhir-mcp/write`, `x-restricted/*.read`) or reject `patient/*` and `user/*` prefixes until compartment enforcement exists; document that a principal can read every patient the server's credentials expose.
- **Merged from**: AI-6

#### M-20: `fhir.capabilities` and the terminology tools skip the security middleware and identity
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/tools/fhir-tools.ts:177-209`; `src/http.ts` and `src/index.ts` (`new TerminologyTools(this.terminologyProvider, this.auditLogger)`)
- **Confidence**: Verified for `fhir.capabilities` and the constructors; terminology handler bodies are Inferred
- **Description**: These entry points skip rate limiting, the validator pipeline and the identity gate. `fhir.capabilities` ignores its `baseUrl` argument, so there is no SSRF there. They return no PHI by design apart from `terminology.expand` (B-3), but an anonymous caller can drive unlimited upstream requests with the server's credentials.
- **Evidence**:
  - file: `src/tools/fhir-tools.ts:177-209`: parses `FhirCapabilitiesSchema` then calls `this.fhirProvider.getCapabilities()`.
  - file: `src/http.ts`, `src/index.ts`: `TerminologyTools` constructed with provider and audit logger only.
- **Suggested Fix**: Route all eight tools through one `SecurityMiddleware.processRequest` call in the dispatcher with a shared context builder; rate-limit by principal or connection.
- **Merged from**: AI-7

#### M-21: Audit records have no integrity protection or sequence number, and `ENABLE_AUDIT=false` silences the trail for non-PHI types
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/audit-logger.ts` (`emit`, `log`); `src/index.ts:55`, `src/http.ts:59`; `docs/SECURITY.md:179`
- **Confidence**: Verified; documented limitation
- **Description**: Records are JSON lines on stderr (or stdout with `AUDIT_SINK=stdout`) with no hash chain, signature, counter or boot marker, so a deleted line is undetectable. `docs/SECURITY.md:179` states the logs are not tamper-proof. `ENABLE_AUDIT=false` makes `log()` return at once; the compliance check then refuses IDENTIFIABLE and RESTRICTED requested types (a sound fail-closed link), but NONE-level reads, searches and writes, including the B-3 carrier case, proceed with no record, and no startup warning appears.
- **Evidence**:
  - file: `src/security/audit-logger.ts` `log()`: first statement `if (!this.enableAudit) return;`; no counter or chain field in `AuditEvent`.
  - file: `src/security/security-middleware.ts` `performComplianceChecks` blocks when `phiLevel !== NONE` and audit is disabled; `docs/SECURITY.md:179`.
- **Suggested Fix**: Add a monotonic `seq` and per-process `bootId` to every record and optionally an HMAC chain under a separate key; warn on stderr when audit is off and refuse writes in that state; say plainly that completeness depends on the collector.
- **Merged from**: AU-2

#### M-22: One burst can lock a shared principal out for a long time, and idle time does not unlock it
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/rate-limiter.ts:202-247` (`checkSuspiciousActivity`), `recordAbuseAttempt`
- **Confidence**: Verified by probe
- **Description**: The score rises by 10 when two calls from one key arrive within 100 ms and by 5 within a second, and falls by 1 only when a call arrives at least a second after the previous one. Above 100 every request is refused. Decay happens only on calls, never with time. On HTTP all callers share one principal id (M-17), so a model issuing more than ten parallel tool calls, or a client retrying a refusal immediately, locks out every user. Fails closed (availability, not a leak).
- **Evidence**:
  - test_result: probe, one `userId`, 15 back-to-back calls: first refusal at call 11 (`SUSPICIOUS_ACTIVITY`), score 150 by call 15; after 5 s idle still refused (score 149); 14 further calls spaced 1.1 s apart did not clear it.
  - file: `src/security/rate-limiter.ts:202-230` (score arithmetic, `score > 100` threshold).
- **Suggested Fix**: Decay the score by elapsed time when read; apply the burst heuristic per connection; make blocks time-limited and enforce the expiry the result already promises (15 minutes); add recovery tests.
- **Merged from**: RL-2

#### M-23: `fhir.search` `params` and `elements` are not validated in production; the injection and parameter checks exist only in a method that tests call
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/input-validator.ts:99-145` (`validateSearchParams`), `:289-295` (`validateSearchArgs`); `README.md:437`
- **Confidence**: Verified
- **Description**: The production schema accepts any object under `params` and any strings under `elements`. `validateSearchParams` (500-character cap, `_count` limit of 1000, sort and element patterns, SQL and XSS deny-lists) is called only from `src/tests/security-integration.test.ts`. So `params._count` is unbounded, `_include`, `_revinclude`, `_has`, `_filter` and `_format` pass through (documented as "passed through without inspecting", `docs/PROMPTS.md:329`), and `elements` reaches the provider unchecked (M-26). Each returned entry is still masked, so this is not a masking bypass; it makes upstream load, response size and probing through `total` (M-11) caller-controlled. README line 437 lists "Joi input validation and sanitization" as an active control, and the unit tests give a false impression that injection patterns are rejected. The SQL deny-list is irrelevant to a FHIR REST backend.
- **Evidence**:
  - grep: `validateSearchParams(` appears in `input-validator.ts` (definition) and `src/tests/security-integration.test.ts` only.
  - file: `src/security/input-validator.ts:290` (`params: Joi.object().optional()`), `:293` (`elements: Joi.array().items(Joi.string()).optional()`); `README.md:437`.
- **Suggested Fix**: Replace `params: Joi.object()` with a schema restricting keys to the identifier pattern and values to bounded strings, numbers or arrays, capping `_count` and rejecting `_include`/`_revinclude`/`_has`/`_filter` unless enabled; validate `elements` with `isValidElementParam`; drop the SQL deny-list; test each rule through `SecurityMiddleware.processRequest`.
- **Merged from**: IV-2

#### M-24: Validation runs expensive, unbounded work before the identity check, and its sanitised output is discarded
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/security-middleware.ts` `processRequest` (order: rate limit, validation, headers, compliance, PHI checks); `src/security/input-validator.ts:46-90`, `:165-195`, `:329-364`; `src/tools/fhir-tools.ts:414-416`
- **Confidence**: Verified for order and discarded output; CPU cost Inferred
- **Description**: For create and update the validator runs `DOMPurify.sanitize` on every string recursively with no depth, count or size limit, before the identity check, so an anonymous caller can force that work for NONE types (B-4) while the limiter does not stop it (M-18). The sanitised copy is used only for `validateResourceSpecific`; `sanitizedData` returns the original `args`, so sanitisation has no effect on what is sent upstream, and its character stripping would corrupt clinical text if used (the documented failing test `should sanitize potentially harmful input` hints at this). Deep nesting recurses to a stack overflow, caught and turned into a denial. Per-string cost not measured.
- **Evidence**:
  - file: `src/security/input-validator.ts:178-189` (`DOMPurify.sanitize` per string, array items via `String(item)`), `:329-364` (`sanitizedData: args`).
  - file: `src/tools/fhir-tools.ts:414-416` (`securityResult.validatedInput || args`); `docs/QA-REPORT.md:43` (sanitisation test listed as a known failure).
- **Suggested Fix**: Move the identity and scope check ahead of validation; reject bodies over a configured size and depth first; remove `sanitizeResource` or make it operate on a limited field set and return its result; never apply SQL-style stripping to clinical content.
- **Merged from**: IV-3

#### M-25: The security-header generator runs on every request but its output is never sent; the README lists "OWASP security headers" as an active control, and `http.ts` sets no hardening headers
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/security-middleware.ts:171-180`; `src/security/security-headers.ts:47`, `:158`, `:166-167`, `:181`, `:193`, `:201-230`; `src/http.ts`; SDK `sse.js` (`handlePostMessage`); `README.md:17`, `:434`
- **Confidence**: Verified
- **Description**: `generateHeaders()` result is returned as `securityResult.headers`, which no handler reads, and `http.ts` writes only `Content-Type` (and the SDK adds `Cache-Control: no-cache` on the SSE stream). The listed control applies to no HTTP response. The SDK also answers an invalid POST body with a 400 that echoes the whole body with no `Content-Type`; the probe confirmed it. Replies lack `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. If the headers were applied, several values would be wrong: `Access-Control-Allow-Origin: null` is not restrictive, `X-XSS-Protection: 1; mode=block` is a legacy filter that OWASP advises setting to `0` (Inferred from general guidance, not re-fetched), `X-Healthcare-Compliant` and `X-PHI-Protection` are self-asserted claims, HSTS `preload` over HTTP is ignored, and the non-default CORS branch can emit invalid combinations.
- **Evidence**:
  - grep: `securityResult.headers` has no match in `src/`; `generateHeaders` has no caller outside `src/security`; in `src/http.ts` `writeHead(` passes only `{ 'Content-Type': 'text/plain' }`.
  - test_result: transport probe: `POST invalid JSON: 400 bodyEchoed=true`; `/sse` response `nosniff=false`, `cache=no-cache`.
  - file: `README.md:434` ("OWASP security headers" under "Active controls").
- **Suggested Fix**: Either send headers from `http.ts` (after fixing the values: drop the two self-attesting headers, set `X-XSS-Protection: 0` or omit it, CORS only for a configured allow-list, no `preload`) or remove the manager and the README claim. Validate POST bodies in `http.ts` and answer a fixed `400 Bad Request` as `text/plain`; add `nosniff` and `no-store` to every response.
- **Merged from**: SH-1, SH-2, HT-4

#### M-26: `fhir.read` appends `elements` to the query unencoded, and `fhir.update` sends `ifMatchVersionId` in a header with no validation
- **Area**: Providers & Transport
- **Location**: `src/providers/fhir-provider.ts:71-73`, `:85-88`; `src/security/input-validator.ts:313`, `:353-380`
- **Confidence**: Verified
- **Description**: Search encodes `elements` through `URLSearchParams` and `isValidElementParam` exists, but read uses neither, so `id&_include=*` becomes extra upstream parameters, issued with the server's token. Each resource is still masked; the exposure is changed upstream behaviour (for example `_format=xml`, whose string reply the JSON-only masking path would receive; Inferred). `If-Match` is wrapped as `W/"<id>"`; Node rejects control characters in headers, so header splitting is not possible (Inferred), but a quote yields a malformed header. Shares its fix with M-23.
- **Evidence**:
  - test_result: axios probe: read URL built as `/Patient/1?_elements=${['id&_include=*','x'].join(',')}` reached the server as `_elements=id` and `_include=*,x`.
  - file: `src/providers/fhir-provider.ts:71-73`; `src/security/input-validator.ts:313`.
- **Suggested Fix**: Build the read URL with `URLSearchParams`, validate each element with `isValidElementParam`, and validate `ifMatchVersionId` against `/^[A-Za-z0-9\-_.]{1,64}$/`.
- **Merged from**: PV-2

#### M-27: Provider HTTP clients follow redirects and accept responses of any size
- **Area**: Providers & Transport
- **Location**: `src/providers/fhir-provider.ts:10-18`; `src/providers/terminology-provider.ts:10-18`
- **Confidence**: Verified for the defaults by probe; impact Inferred
- **Description**: `axios.create` sets `timeout` only. The probe followed a cross-host 302 and accepted a 20 MB body. A compromised or misconfigured upstream, or a proxy redirecting to a login page elsewhere, makes the server call a host it was not configured for. The `Authorization` header was not forwarded on that redirect with `follow-redirects` 1.16.3, but the lockfile pins 1.15.11 (audited as leaking custom headers), so exposure for the shipped version is Unverified (this corrects the earlier "could send" wording). Large responses are held, parsed, cloned by the masking engine and serialised again; `params._count` is uncapped (M-23), and the 30 s timeout bounds time, not bytes. The 30 s timeout itself passes the timeout check.
- **Evidence**:
  - test_result: axios 1.12.0 probe: `GET /redir` (302 to another host) followed, second host saw `Authorization: absent`; `GET /big` accepted (`size 20971528`).
  - file: `src/providers/fhir-provider.ts:10-18` (options present: `baseURL`, `headers`, `timeout`); lockfile `axios` 1.12.0, `follow-redirects` 1.15.11.
- **Suggested Fix**: Set `maxRedirects: 0` (or a `beforeRedirect` refusing an origin change), `maxContentLength` and `maxBodyLength` (for example 5 MB); cap `_count`; upgrade axios and run `npm audit fix` (H-6).
- **Merged from**: PV-3

#### M-28: Default endpoints are public third-party test servers, so a server started with no configuration sends queries and writes to the internet, and a token set without a matching base URL goes to that third party
- **Area**: Providers & Transport
- **Location**: `src/index.ts:43`, `:47`, `:193-194`; `src/http.ts:47-53`
- **Confidence**: Verified for the defaults; token case Inferred
- **Description**: With `FHIR_BASE_URL` unset the server talks to `hapi.fhir.org`, a public sandbox, and `TERMINOLOGY_BASE_URL` defaults to `tx.fhir.org`. Search parameters, ids and, through `fhir.create` and `fhir.update`, full resource bodies leave the process there; the PHI guard masks what comes back, not what goes out. `FHIR_TOKEN` and `TERMINOLOGY_TOKEN` are independent of the URLs, so a token set with a default URL is sent as a bearer header to the public host. The README documents the defaults, so this is a design decision, but it conflicts with the fail-closed posture of `parsePhiGuardMode` and `servicePrincipalFromEnv`.
- **Evidence**:
  - file: `src/index.ts:43` (`process.env.FHIR_BASE_URL || 'https://hapi.fhir.org/baseR4'`), `:45` (`bearerToken: process.env.FHIR_TOKEN`), `:47`, `:49`; same in `src/http.ts:47-53`.
  - file: `README.md:341-353` documents the default URLs.
- **Suggested Fix**: Refuse to start without `FHIR_BASE_URL` unless `FHIR_ALLOW_PUBLIC_DEMO=true`, and refuse a token combined with a default URL. List `FHIR_BASE_URL` as `isRequired: true` and the tokens as `isSecret: true` in `server.json`. Add a README warning that writes go to a public server by default.
- **Merged from**: PV-4

#### M-29: `terminology.expand` fails on a valid empty expansion, `fhir.capabilities` fails when a resource entry has no `interaction`, and `terminology.lookup` drops `false` and `0` values
- **Area**: Providers & Transport
- **Location**: `src/tools/terminology-tools.ts:112`; `src/tools/fhir-tools.ts:190-191`; `src/providers/terminology-provider.ts:61-66`
- **Confidence**: Verified for the code; how often upstreams send these shapes is Inferred
- **Description**: `ValueSet.expansion.contains` is normally omitted for an empty expansion (Inferred from the FHIR specification, not re-fetched), but `expansion.expansion.contains.length` throws a `TypeError` after the upstream call succeeded, and the caller sees `Error expanding ValueSet: Cannot read properties of undefined ...` with `isError: true`. An empty answer is clinically meaningful and a model may retry or conclude the service is broken. `r.interaction.map(...)` fails the whole `fhir.capabilities` call on one entry without `interaction` (low). The `||` chain in `lookup` turns `valueBoolean: false` and `valueInteger: 0` into `undefined` (low).
- **Evidence**:
  - file: `src/tools/terminology-tools.ts:112`; `src/tools/fhir-tools.ts:190-191`; `src/providers/terminology-provider.ts:62-66`.
  - grep: no test references `TerminologyTools` or the providers (H-13).
- **Suggested Fix**: Use `expansion.expansion?.contains?.length ?? 0`, `(r.interaction ?? []).map(...)`, and pick the `value[x]` by key presence or with `??`; add one test per case.
- **Merged from**: PV-6

#### M-30: HTTP sessions are unbounded in number and lifetime and are not bound to the caller that opened them; the token check leaks the token length
- **Area**: Providers & Transport
- **Location**: `src/http.ts` (`sessions` map, `/sse` branch, POST `/mcp` branch, `tokenMatches`); SDK `sse.js`
- **Confidence**: Verified by probe for acceptance; memory impact Inferred
- **Description**: Each `GET /sse` creates a transport and a new MCP `Server`, removed only when the socket closes: no total or per-caller cap, no idle timeout, no keep-alive. A POST from a different TCP connection into an existing session was accepted. Session ids are v4 UUIDs (122 random bits), so guessing is impractical; the risk is a leaked id (the id travels in the `/mcp?sessionId=` query, which proxies log), after which the holder can inject requests whose replies go to the owner. With one shared token (M-17) this gives no extra privilege; in open mode (H-1) it lets anyone act inside another client's session. `tokenMatches` returns early on differing lengths, so timing reveals the secret's length. `/sse` never reaches the rate limiter.
- **Evidence**:
  - test_result: transport probe: `SSE sessions opened: 149/150` (one probe request did not complete; the source has no limit); `POST into that session from another connection: 202 Accepted`.
  - file: `src/http.ts` `tokenMatches` (`if (expected.length !== actual.length) return false;` before `timingSafeEqual`); SDK `sse.js` (`this._sessionId = randomUUID()`).
- **Suggested Fix**: Cap total sessions and sessions per authenticated caller or address, close idle sessions, send keep-alive comments, store the principal or token fingerprint at `/sse` and require it on `/mcp`, and compare `sha256(expected)` with `sha256(actual)` in constant time. Move the session id out of the query string when moving to the current SDK transport.
- **Merged from**: HT-3, AI-10

#### M-31: With `NODE_ENV` unset, the bridge returns stack traces with file-system paths and echoes submitted values in errors
- **Area**: Providers & Transport
- **Location**: `packages/examples/http-bridge/src/security/headers.ts` `securityErrorHandler`; route `catch` blocks in `src/index.ts`; `src/security/validation.ts` `validateRequest`; the 404 handler
- **Confidence**: Verified by probe
- **Description**: Any `NODE_ENV` other than `production` counts as development. A malformed JSON body returned a 400 whose JSON has a `stack` field with file-system paths; an unknown tool returned the MCP error text; a 404 echoed the request path and query; a validation error echoed the rejected value. Search fields such as `name`, `family`, `birthdate` and `identifier` are patient data, so error replies and logs can carry PHI. The Docker image sets `NODE_ENV=production`, which removes the stack and message but not the validation echo or the 404 path echo.
- **Evidence**:
  - test_result: bridge probe: `malformed JSON: 400 stackField=true stackHasFsPath=true`; `POST /tools/nope: 500 ... unknownToolText=true`; `404 echoes path: 404 true`; `validation 400 echoes submitted value: 400 true` (a marker sent in `birthdate` came back).
  - file: `headers.ts` (`stack: err.stack` in the non-production branch); `validation.ts` (`value: detail.context?.value`).
- **Suggested Fix**: Treat everything except explicit `development` as production; never return `stack`; return field names only in validation details; do not echo `originalUrl`.
- **Merged from**: BR-3

#### M-32: The bridge's generic `/tools/:toolName` route bypasses the per-route schemas, write rate limit and HTTPS check, and the HTTPS check trusts a client header
- **Area**: Providers & Transport
- **Location**: `packages/examples/http-bridge/src/index.ts` (`app.post('/tools/:toolName', fhirRateLimit, validateToolParameters, ...)`); `src/security/headers.ts` `sensitiveEndpointSecurity`; `Dockerfile`, `docker-compose.yml` (`REQUIRE_HTTPS`)
- **Confidence**: Verified from source
- **Description**: `/tools/fhir.create` and `/tools/fhir.update` reach the same tools as `/fhir/create` and `/fhir/update` but skip `validationSchemas.fhirResource`, `writeRateLimit` and `sensitiveEndpointSecurity`; `validateToolParameters` checks only the name pattern and a 100 kB size. In production the HTTPS check accepts any request carrying `X-Forwarded-Proto: https`, which a direct client can send. `REQUIRE_HTTPS` is read only for the startup banner, so `REQUIRE_HTTPS=false` in `docker-compose.yml` has no effect (Inferred; not run in production mode).
- **Evidence**:
  - file: `http-bridge/src/index.ts` route middleware lists; `headers.ts` (`req.get('X-Forwarded-Proto') !== 'https'`).
  - grep: `REQUIRE_HTTPS` appears in the bridge only in the startup `console.log`.
- **Suggested Fix**: Remove the generic route or restrict it to an allow-list of read-only tools with the named routes' middleware; trust `X-Forwarded-Proto` only when `trust proxy` names a real proxy; make `REQUIRE_HTTPS` the switch it is documented to be.
- **Merged from**: BR-4

#### M-33: Many passing tests exercise the unit under test, not the production call path
- **Area**: Tests & CI
- **Location**: `src/tests/security-integration.test.ts`; `src/tests/phi-protection.test.ts`; `src/tests/fixtures/masking-harness.ts`, `phi-harness.ts`
- **Confidence**: Inferred (from imports and coverage; test bodies were not all read)
- **Description**: The security integration tests call `InputValidator`, `RateLimiter` and `SecurityMiddleware` directly with constructed inputs, so a pass for `validateSearchParams` says nothing about whether production calls it (M-23). The masking harnesses feed fixtures to a real `PhiGuard`, which tests the masking engine (84 to 96 percent coverage), but they stop short of the `fhir.read` and `fhir.search` handlers, so the handler-to-guard wiring that B-3 and M-11 concern is tested only in `phi-fail-closed.test.ts` (`fhir-tools.ts` 29 percent covered).
- **Evidence**:
  - command_output: import search over `src/tests/**/*.ts`; coverage for `fhir-tools.ts` (29.29 percent lines).
  - file: `src/tests/phi-fail-closed.test.ts` is the only test importing `fhir-tools`.
- **Suggested Fix**: Add handler-level tests that run `handleRead`, `handleSearch` and `handleCreate` against a stub provider and assert on the final client payload and audit record (including `total` and `nextPage`), as the regression suite for the Blocker and High PHI findings (H-13).
- **Merged from**: T-3

#### M-34: The release trigger has no protection: any `v*` tag push releases, with no branch, version or environment check
- **Area**: Tests & CI
- **Location**: `.github/workflows/release.yml:3-6`, `:34-35`
- **Confidence**: Verified for the file; risk Inferred
- **Description**: The version comes from the tag and is never compared with `package.json` (`1.0.0`) or a future `server.json`; a `v2.0.0` tag would release 2.0.0 from a 1.0.0 tree. There is no check that the tag is on the default branch, no `environment:` with required reviewers and no `concurrency` guard. The registry docs advise restricting publishing to the default branch or release tags and using a protected environment for PAT auth.
- **Evidence**:
  - file: `.github/workflows/release.yml:3-6` (`on.push.tags: 'v*'`), `:35` (`GITHUB_REF#refs/tags/v`); `package.json:3` both `1.0.0`.
  - grep: `environment|concurrency|permissions` returns nothing in either workflow.
  - doc_reference: https://modelcontextprotocol.io/registry/github-actions.md.
- **Suggested Fix**: First step: fail unless the tag equals `v` plus the version in `packages/mcp-fhir-server/package.json` (and `server.json`), and the commit is an ancestor of `origin/main`. Put publish in a protected environment (for example `mcp-registry-publish`) with required reviewers; add `concurrency: release`.
- **Merged from**: CI-3

#### M-35: Release workflow hardening: deprecated actions, no `permissions`, and the tag interpolated into the shell
- **Area**: Tests & CI
- **Location**: `.github/workflows/release.yml:41`, `:48` (`actions/create-release@v1`), `:79` (`actions/upload-artifact@v3`); `.github/workflows/ci.yml`
- **Confidence**: Verified for the references; current behaviour on GitHub is Unverified
- **Description**: `actions/create-release` is archived and `upload-artifact` v3 is the deprecated major (not re-fetched); if the artifact step fails, the job fails after the GitHub Release exists. Neither workflow declares `permissions:`, so the token gets the repository default (not readable from the checkout, so Unverified). The step expands `${{ steps.version.outputs.version }}` into the script text; Git allows `$`, `(`, `)` and backticks in tag names, so a crafted tag could run commands (small extra exposure, since tag pushers can already edit workflows; the future publish job would add an npm token). Actions are pinned to major tags, not SHAs.
- **Evidence**:
  - file: `.github/workflows/release.yml:41,48,79`; `ci.yml` uses `actions/checkout@v4` and `setup-node@v4`.
  - grep: `permissions` over `.github/workflows/*.yml`: no match.
- **Suggested Fix**: Replace `create-release` with `gh release create` or `softprops/action-gh-release`; move to `upload-artifact@v4`; pin third-party actions to SHAs; add `permissions: contents: read` to `ci.yml`, `contents: write` on the release job and `id-token: write` on the publish job only; pass the tag via `env:` and validate it against `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`; set the repository default token to read-only.
- **Merged from**: CI-5, CI-6, CI-11

#### M-36: No dependency audit, provenance, tarball check or secret scan in CI or release
- **Area**: Tests & CI
- **Location**: `.github/workflows/ci.yml:26-61`; `.github/workflows/release.yml:24-31`
- **Confidence**: Verified for absence
- **Description**: Requirement 7.3 asks for audit and provenance steps. Neither workflow runs `npm audit`, `--provenance`, `npm pack --dry-run`, a secret scanner, or a check that `dist/index.js` is in the tarball. An `--audit-level=high` step would be red today (H-6). A pack check would have caught H-3 and M-1. Provenance is a hardening option, not a registry requirement.
- **Evidence**:
  - grep: `audit` and `provenance` over `.github/workflows/*.yml`: no match; both files read in full with no `npm pack` or secret-scanning step.
  - command_output: `npm audit --omit=dev --registry=https://registry.npmjs.org` exit 1, 16 vulnerabilities (H-6).
- **Suggested Fix**: After H-6, add `npm audit --omit=dev --audit-level=high`; add `npm pack --dry-run -w @fhir-mcp/server` with an assertion that `dist/index.js` is listed and no `dist/tests/` entry exists; add `--provenance` with `id-token: write`; enable secret scanning with push protection.
- **Merged from**: CI-7


### Low

#### L-1: Other package metadata observations: no `types`/`exports`, and a short `description`
- **Area**: Publish Readiness
- **Location**: `packages/mcp-fhir-server/package.json:4-9`
- **Confidence**: Verified
- **Description**: `main` is set without `exports` or `types`, although declarations are emitted. This matters only for library use; for a stdio server it is cosmetic. The `description` is "FHIR-MCP server for FHIR operations" (36 characters), within the 100-character `server.json` limit.
- **Evidence**:
  - file: `packages/mcp-fhir-server/package.json:4-9`; root `tsconfig.json` (`declaration: true`).
- **Suggested Fix**: Add `"types": "dist/index.d.ts"` if library use is intended; otherwise no action. Reuse a description of at most 100 characters in `server.json`.
- **Merged from**: PR-11

#### L-2: Four docs link to a `SECURITY.md` anchor that does not exist
- **Area**: Docs & Licensing
- **Location**: `docs/AI_INTEGRATION.md:10`, `docs/QUICKSTART.md:258`, `packages/examples/claude-client/README.md:69`, `packages/examples/copilot-integration/README.md:171`
- **Confidence**: Verified
- **Description**: All link to `SECURITY.md#known-open-security-issues`; the matching section is "Security issues found by the live audit" (`#security-issues-found-by-the-live-audit`). The links land at the top of the page.
- **Evidence**:
  - grep: `known-open-security-issues` appears only in the four files; no heading containing "Known" in `docs/SECURITY.md`; heading at line 191.
- **Suggested Fix**: Point the links at `#security-issues-found-by-the-live-audit` or rename the heading.
- **Merged from**: DL-4

#### L-3: Smaller documentation gaps: rate-limit buckets, drifting line numbers, sample version strings
- **Area**: Docs & Licensing
- **Location**: `docs/SECURITY.md` (rate-limit section, `:263`); `README.md`; `docs/AI_INTEGRATION.md:180`, `:358`
- **Confidence**: Verified
- **Description**: Source has six buckets (`default` 100, `phi_access` 20, `search` 50, `write` 10, `emergency` 5, `ip_based` 200); README and AI_INTEGRATION quote only four. `docs/SECURITY.md:263` cites `input-validator.ts:423-430`; the function starts at 422 (the claim of 20 entries is correct). AI_INTEGRATION shows sample versions `1.0.0` and `0.1.0`, adding two version strings next to M-6. The `phi_strict` bucket is also undocumented and unreachable (L-15).
- **Evidence**:
  - file: `src/security/rate-limiter.ts:61-97`; `docs/SECURITY.md:263`; `docs/AI_INTEGRATION.md:180`, `:358`.
- **Suggested Fix**: Mention all six buckets, use file-only references in prose, mark sample versions as placeholders.
- **Merged from**: DL-7

#### L-4: Dev-tool advisories: a critical `handlebars` chain and further high advisories in test and lint tooling
- **Area**: Dependencies & Build
- **Location**: root `package.json` and `packages/mcp-fhir-server/package.json` `devDependencies`; `package-lock.json`
- **Confidence**: Verified for advisories; exposure Inferred
- **Description**: The full `npm audit` reports 31 vulnerabilities (1 low, 6 moderate, 22 high, 2 critical). Beyond H-6 and M-9 the items are dev-only and not in the tarball: `handlebars` (critical, via Jest and ts-jest), `minimatch`, `brace-expansion`, `js-yaml`, `picomatch`, `flatted`, `browserslist`, `ajv`, `@babel/core`, `baseline-browser-mapping`, `@typescript-eslint/*`. Impact is limited to developer machines and runners processing untrusted input. The `@typescript-eslint` fix needs a breaking major.
- **Evidence**:
  - command_output: `npm audit --registry=https://registry.npmjs.org`: `31 vulnerabilities (1 low, 6 moderate, 22 high, 2 critical)`; `handlebars 3.0.0 - 4.7.9` critical.
- **Suggested Fix**: Run `npm audit fix` for non-breaking items and schedule the `@typescript-eslint` upgrade separately; do not block publishing on this.
- **Merged from**: DB-4

#### L-5: Unreferenced or loosely referenced files at the repository root, including a tracked local settings file
- **Area**: Dependencies & Build
- **Location**: `audit-logger-test.js`, `manual-qa-test.js`, `test-endpoints.http`, `codex.toml`, `.claude/settings.local.json`, `spec/`, `scripts/connectivity-search.js`
- **Confidence**: Verified for references; intent Inferred; the contents of `.claude/settings.local.json` are Unverified
- **Description**: `audit-logger-test.js` is referenced by no script, workflow or doc, uses CommonJS `require` on the ESM build output and looks like a one-off investigation script. `manual-qa-test.js` is referenced from docs (`README.md:329-330`, `docs/QUICKSTART.md:283`, `docs/QA-REPORT.md:80`) but not from scripts or CI. `test-basic-functionality.js` is not stray (run by CI, release and `scripts/release.sh`). `test-endpoints.http`, `codex.toml`, `spec/*.md` and `scripts/connectivity-search.js` have no reference. `.claude/settings.local.json` is tracked in git; its content could not be read in this environment, so whether it holds private paths or permissions is Unverified. None of these is in the tarball.
- **Evidence**:
  - command_output: `git ls-files` lists all of the above as tracked.
  - grep: `audit-logger-test.js` appears only in `.kiro` spec files; `manual-qa-test.js` only in the three docs above.
- **Suggested Fix**: Delete `audit-logger-test.js` or move it into `scripts/` with ESM imports; move `manual-qa-test.js` and `test-endpoints.http` under `tests/` or `scripts/`; open `.claude/settings.local.json`, confirm it holds no tokens or private paths, then untrack it and add it to `.gitignore`; decide whether `spec/` and `codex.toml` belong in a public repository.
- **Merged from**: DB-6, SS-2

#### L-6: Node 18 is in the supported matrix
- **Area**: Dependencies & Build
- **Location**: root `package.json` (`engines.node >=18`); `.github/workflows/ci.yml` matrix
- **Confidence**: Inferred
- **Description**: `isomorphic-dompurify@2.26.0` declares `node >=18`, so the range is internally consistent and the review machine ran Node 22.21.0. Node 18 has reached end of life (general knowledge, not checked against the live schedule); it adds support burden and blocks newer dependency majors (H-5, H-6). The server package has no `engines` field (M-2).
- **Evidence**:
  - file: root `package.json` `engines`; `ci.yml` `node-version: [18.x, 20.x, 22.x]`.
  - command_output: `node --version` printed `v22.21.0`; installed `isomorphic-dompurify` `engines` printed `{"node":">=18"}`.
- **Suggested Fix**: Verify the Node release schedule, then set `engines.node` to the lowest supported LTS in both `package.json` files and align the CI matrix.
- **Merged from**: DB-8

#### L-7: `narrative-scrubber.ts` is unreachable in production
- **Area**: PHI Protection
- **Location**: `src/security/phi-authorization-engine.ts:249`; `src/security/phi-classifier.ts:35-36`, `:345-370`; `src/security/narrative-scrubber.ts`
- **Confidence**: Verified
- **Description**: `narrativePolicy: 'scrub'` is the only caller of `scrubNarrative`, and the only production construction of the classifier passes no options, so the policy is always `'remove'` (the safe default). About 240 lines of regex heuristics ship but cannot run, and any docs claim about narrative scrubbing refers to a mode nobody can enable. If exposed: `stripTags` uses `<(script|style)\b[^>]*>[\s\S]*?<\/\1>`, which can be quadratic on many unclosed tags (Inferred, not run), and scrub results keep matched values. The scrubber is regex-based; DOMPurify is used only in `input-validator.ts`, with no hooks or in-place mode.
- **Evidence**:
  - grep: `narrativePolicy` and `new PHIClassifier(` in `src/**/*.ts` outside tests: the classifier's own constructor and the one call at `phi-authorization-engine.ts:249`.
  - file: `src/security/narrative-scrubber.ts:22-26` ("best-effort ... never complete").
- **Suggested Fix**: Delete the scrubber and the `'scrub'` policy from the published build, or expose the option and test it through `PhiGuard`; do not describe narrative scrubbing in docs unless reachable.
- **Merged from**: PHI-4

#### L-8: Output is pseudonymised, not de-identified: dates, `gender`, `deceased*`, `multipleBirth*` and `maritalStatus` pass through
- **Area**: PHI Protection
- **Location**: `src/types/phi-types.ts` (`DEFAULT_MASKING_RULES`); `docs/SECURITY.md:9`, `:359`
- **Confidence**: Verified by probe; documented limit
- **Description**: `Patient.deceasedDateTime`, `gender`, `multipleBirthInteger`, `Observation.effectiveDateTime` and `Condition.onsetDateTime`/`recordedDate` pass through masking; `Patient.birthDate` is removed. `docs/SECURITY.md:359` says neither Safe Harbor nor Expert Determination is claimed, but `docs/SECURITY.md:9` says "de-identified according to policy". Do not call the server "de-identifying" in `server.json` or the README.
- **Evidence**:
  - test_result: probe, `safe` mode: `deceasedDateTime`, `gender`, `multipleBirth`, `effectiveDateTime`, `onsetDateTime`, `recordedDate` present in masked output.
  - file: `docs/SECURITY.md:359`.
- **Suggested Fix**: Use "pseudonymises" in the registry description and README; if Safe Harbor is a goal, generalise dates to year and remove `deceased*` and `multipleBirth*`.
- **Merged from**: PHI-6

#### L-9: The `MINIMAL` PHI level never applies: every resource with an `id` is raised to IDENTIFIABLE
- **Area**: PHI Protection
- **Location**: `src/security/phi-classifier.ts:110-114`, `:153-165`; `src/types/phi-types.ts` (matrix comments)
- **Confidence**: Verified by probe
- **Description**: `analyzeResourceContent` sets `hasDirectIdentifiers` for any key named `id`, and `determineFinalPHILevel` raises MINIMAL on it. Every server resource has an `id`, so `Organization`, `Location`, `Practitioner`, `PractitionerRole`, `Device`, `HealthcareService` and `ResearchStudy` behave as IDENTIFIABLE. This fails closed (no leak) but contradicts the matrix comments and docs ("masked") and makes organisation lookups unusable without patient access. It is the open policy question behind three of the 8 known test failures (H-12).
- **Evidence**:
  - test_result: probe: `Organization` denied for `nobody` and anonymous callers, allowed with `contact` removed for a clinician.
  - file: `src/security/phi-classifier.ts:110-113`, `:159-161`.
- **Suggested Fix**: Exclude the top-level `id` from `hasDirectIdentifiers` (look at `identifier` only) or delete MINIMAL and update the docs; add a test for the intended behaviour.
- **Merged from**: PHI-7

#### L-10: `PhiGuard.maskResource()` is a public, unused legacy masker that leaves free text, display names and `Patient/<id>` references in the clear
- **Area**: PHI Protection
- **Location**: `src/security/phi-guard.ts:153-258`
- **Confidence**: Verified
- **Description**: The comment at `:98-102` says the legacy fall-through "has been removed", but the method and helpers remain public and ship. A later caller choosing it over `authorizeAndMaskResource()` gets much weaker protection than the docs describe. The probe left a note's text, a subject display name and the `Patient/<id>` reference intact; the national-ID identifier was removed.
- **Evidence**:
  - test_result: probe, `safe` mode: markers for `note[].text`, `subject.display` and `Patient/<id>` present.
  - grep: no production caller of `maskResource(` in `src/**/*.ts` besides its definition.
- **Suggested Fix**: Delete `maskResource` and its helpers (and `maskFields`/`removeFields` in `PhiGuardConfig` if unused) or make it delegate to the engine.
- **Merged from**: PHI-8

#### L-11: The rate limiter writes identity fields to `console.warn`, outside the audit allowlist and outside `ENABLE_AUDIT`
- **Area**: PHI Protection
- **Location**: `src/security/rate-limiter.ts:254-260` (`recordAbuseAttempt`), `:404-408` (`emergencyBypass`); `src/tests/phi-fail-closed.test.ts:412-448`
- **Confidence**: Verified
- **Description**: Both calls print `userId`, `sessionId` or `ipAddress`, `operation` and a timestamp straight to stderr, skipping the key allowlist, length caps and the `ENABLE_AUDIT=false` switch, in a different format from the JSON audit records. The values are operational identifiers, not resource fields. The structural guard test flags only lines whose arguments contain `resource`, `entry`, `error`, `payload` or `bundle`, so these multi-line calls are invisible to it. `emergencyBypass` has no caller outside tests (Inferred from earlier searches, not re-run).
- **Evidence**:
  - file: `src/security/rate-limiter.ts:254`, `:404` (`console.warn(...)` with object literals holding `userId`, `sessionId`, `ipAddress`, `operation`); `src/tests/phi-fail-closed.test.ts:424-445`.
- **Suggested Fix**: Route both through `AuditLogger.log` with allowlisted keys; make the structural test flag every `console.*` call outside `audit-logger.ts` and the startup banner.
- **Merged from**: PL-3

#### L-12: The audit field allowlist includes caller free text: `filter`, `url`, `system` and `code`
- **Area**: PHI Protection
- **Location**: `src/security/audit-logger.ts` (`AUDIT_SAFE_KEYS`); `src/tools/terminology-tools.ts:109-114`, `:134-139`, `:164-169`
- **Confidence**: Verified for the allowlist; abuse Inferred
- **Description**: `filter` is the free-text filter sent to `terminology.expand`; `code` and `system` are unconstrained caller strings (the Zod rules were not read in full). They are capped at 200 characters but not pattern-checked, so a model that puts a patient name in `filter` writes it to the audit stream. The caller controls what it sends, so the risk is low. `sourceCode` and `sourceSystem` are not allowlisted and are dropped, which is inconsistent but safe.
- **Evidence**:
  - file: `src/security/audit-logger.ts` `AUDIT_SAFE_KEYS` ("Terminology operations" block); `src/tools/terminology-tools.ts:109-114`, `:134-139`.
- **Suggested Fix**: Log booleans or lengths (`hasFilter`, `filterLength`) and constrain `url`, `system` and `code` to a URL or code pattern before logging.
- **Merged from**: PL-5

#### L-13: Documentation and test comments about the audit stream and the golden corpus have drifted from the code
- **Area**: PHI Protection
- **Location**: `docs/SECURITY.md:171`; `src/tests/golden-corpus.test.ts` header comment; `src/tests/fixtures/masking-harness.ts` comments
- **Confidence**: Verified
- **Description**: `docs/SECURITY.md:171` says the authorization catch logs the error class only, true only for that catch (M-13). The golden corpus header says the expected files "record CURRENT, STILL-LEAKY behaviour on purpose", that several contain the canary, and that the hash is an unsalted sha256 prefix. All six `expected.json` files record no canary leak, and the pseudonyms are already HMAC tokens. The harness comments describe a "master" state that no longer exists. A reader is misled in the unsafe direction.
- **Evidence**:
  - command_output: for each of the six golden cases `canaryLeaks.plaintext`, `numericEntities` and `base64` are `false` in `expected.json`.
  - file: `src/tests/golden-corpus.test.ts` header ("READ THIS BEFORE REGENERATING", "HASH STABILITY").
- **Suggested Fix**: Update the comments to say the corpus records no leak and that any `true` in `canaryLeaks` is a regression; extend `docs/SECURITY.md:171` to name the tool-layer catches once M-13 is fixed.
- **Merged from**: PL-6

#### L-14: Dormant break-glass code is weak and its configuration flag is hard-wired on
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/phi-guard.ts:83` (`allowEmergencyAccess: true`); `src/security/phi-authorization-engine.ts:493-500`, `:541-600`, `:609-650`; `src/security/identity.ts:182`
- **Confidence**: Verified
- **Description**: Unreachable today: `emergencyAccessEnabled` is pinned `false` and no tool or transport calls `requestEmergencyAccess` (only tests do), so `allow-bypass` / `emergency-grant` cannot occur. But the engine is built with `allowEmergencyAccess: true`, the opposite of the fail-closed default, and the method is public. If wired up later: any 10-character text containing a word like "urgent" passes the justification check, a grant may name `resourceId: '*'`, grant ids use `Math.random()`, and the result is unmasked. `updateConfig` is also public with no caller.
- **Evidence**:
  - file: `src/security/phi-guard.ts:83`; `src/security/identity.ts:182` (`emergencyAccessEnabled: false as const`).
  - grep: `requestEmergencyAccess` outside `src/tests`: only its definition.
- **Suggested Fix**: Set `allowEmergencyAccess: false` as a constructor option no env var can change, or delete the grant code and the `emergency-grant` bypass so the unmasked route does not exist in the published code.
- **Merged from**: AI-8

#### L-15: Several rate-limit controls are configured but cannot take effect
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/rate-limiter.ts:52`, `:94-100`, `:107`, `:170`, `:231-234`, `:387-`; `src/index.ts:82-89`; `src/http.ts`; `src/security/security-middleware.ts:517-521`
- **Confidence**: Verified
- **Description**: (a) `ipAddress` is never set, so the `ip_based` bucket and IP block list never run. (b) `phi_strict` (10 per minute in `safe` mode) is registered at startup but `selectConfig` never returns it. (c) `resetLimits('*')` matches no key, so `SecurityMiddleware.reset()` does nothing. (d) The cleanup `setInterval` is not unreferenced, so an embedder or test run stays alive (see L-22). (e) `emergencyBypass` and `handleEmergencyBypass` admit any caller and are public; only tests call them. `docs/SECURITY.md` already warns not to rely on the limiter and does not mention `phi_strict`.
- **Evidence**:
  - grep: `ipAddress` set in no handler under `src/tools`; `phi_strict` only at the two registration sites; `handleEmergencyBypass` only in `security-middleware.ts` and `src/tests/security-integration.test.ts`.
  - file: `src/security/rate-limiter.ts:52` (`setInterval(...)` without `unref`).
- **Suggested Fix**: Pass a connection id and remote address down (M-18) or delete the IP code; select `phi_strict` in `selectConfig` or delete it; make `reset()` clear both maps; delete the emergency bypass methods unless a caller and authorization are added (L-14).
- **Merged from**: RL-3

#### L-16: Two PHI-related checks in the middleware are stubs or mislabelled
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/security-middleware.ts:364-369` (`checkRecentPHIRequests`), `:328-` (`performPHISecurityChecks`), `auditSecurityEvent`
- **Confidence**: Verified
- **Description**: The excessive-PHI-access check compares a counter with 50, but the counter function returns 0 ("return a mock value"), so it never denies. The off-hours branch uses the server's local clock, flags only IDENTIFIABLE types and writes `off_hours_phi_access`, which `auditSecurityEvent` records as `success: false` because the name lacks "passed" or "granted", although the request is allowed, so the trail reads as a denial. The docs make no bulk-access claim (no match for `bulk`, `EXCESSIVE_PHI`, `off-hours`).
- **Evidence**:
  - file: `src/security/security-middleware.ts:364-369` (`return 0;` after the "mock value" comment); `success: event.includes('passed') || event.includes('granted')` in `auditSecurityEvent`.
- **Suggested Fix**: Delete the bulk branch or implement it with a bounded counter keyed on the principal; record allowed-but-flagged events as `success: true` with a `flag` field; use UTC or a configured time zone.
- **Merged from**: MW-1

#### L-17: A failure while selecting nested masking rules falls back to the type-level default, not the full rule set
- **Area**: AuthZ/Identity/Audit
- **Location**: `src/security/phi-authorization-engine.ts:275-285`
- **Confidence**: Inferred
- **Description**: The comment says "fail closed", but the catch returns `DefaultNestedMaskingRuleResolver`, which the same comment calls "a FLOOR, not the real verdict": it misses the runtime upgrades from `classifyResource`. If `classifyResource` throws for a nested resource, it is masked with type-level rules. This degrades, not allows: unknown types get RESTRICTED rules, and the masking engine treats an empty rule set as a resolver failure (`phi-masking-engine.ts:572-573`). No input that makes the classifier throw was found, and the outer resource still gets full masking. No `catch` under `src/security` lets a request through.
- **Evidence**:
  - file: `src/security/phi-authorization-engine.ts:277-285` (`catch { return floor.getRulesFor(resource); }`); `src/security/phi-masking-engine.ts:572-577` for contrast.
- **Suggested Fix**: Return the RESTRICTED rule set in the catch, as the masking engine does, and add a test with a nested resource that makes the classifier throw.
- **Merged from**: FO-1

#### L-18: Configured base URLs are not validated, so plain `http://`, a non-URL or embedded credentials are accepted
- **Area**: Providers & Transport
- **Location**: `src/index.ts:43-50`, `:193-194`; `src/providers/fhir-provider.ts:9-12`; `src/providers/terminology-provider.ts:9-12`
- **Confidence**: Verified
- **Description**: The URL is only stripped of a trailing slash. `FHIR_BASE_URL=http://host/fhir` with `FHIR_TOKEN` sends the token in clear text; a typo fails at the first request, not startup; the banner prints the full URL, so `user:password@` would reach the log. This is operator-controlled configuration, not an injection route.
- **Evidence**:
  - file: lines above; grep: `new URL(` appears only at `http.ts:298` in `src/`.
- **Suggested Fix**: Parse both URLs with `new URL()` at startup, require `https:` unless loopback or `ALLOW_INSECURE_UPSTREAM=true`, reject embedded credentials, and print only `origin + pathname`.
- **Merged from**: PV-5

#### L-19: A tool call with no `arguments` throws an unguarded `TypeError`, and the Zod schemas in `schemas.ts` are mostly dead code
- **Area**: Providers & Transport
- **Location**: `src/tools/fhir-tools.ts:215-226`, `:328-338`, `:389-399`, `:440-450`; `src/index.ts:151`, `:155-171`; `src/tools/schemas.ts`
- **Confidence**: Verified from source; client-visible text Inferred
- **Description**: `arguments` is optional in MCP; `args.resourceType` is read while building the context, before each handler's `try`, so the error reaches the dispatcher and the client sees `Cannot read properties of undefined (reading 'resourceType')`. No stack trace or path is returned (no `.stack` reference in `src/`), so Requirement 6.3's leak criteria are not met. `FhirSearchSchema`, `FhirReadSchema`, `FhirCreateSchema`, `FhirUpdateSchema` and `AuthLoginSchema` are defined but unused; `FhirSearchSchema.count` has no range, unlike Joi's 1 to 1000. SDK 0.5.0 is assumed not to enforce the advertised `inputSchema` (Inferred; SDK call handler not read).
- **Evidence**:
  - file: `src/tools/fhir-tools.ts:223` (`resourceType: args.resourceType` before `try` at `:228`), same at `:335`, `:396`, `:447`.
  - grep: those four schema names outside `schemas.ts`: no match.
- **Suggested Fix**: Move context construction inside the `try` or default `args` to `{}`; parse each tool's input with one schema as the first statement of the handler; delete unused schemas; return a fixed `Invalid arguments` message.
- **Merged from**: PV-7

#### L-20: Bridge correctness gaps: request shapes do not match the server's tool schemas, no `initialize` handshake, no handling of a child exit
- **Area**: Providers & Transport
- **Location**: `packages/examples/http-bridge/src/security/validation.ts`; `src/index.ts` (`startMcpServer`, `sendRequest`); `packages/mcp-fhir-server/src/tools/schemas.ts`
- **Confidence**: Verified from source; runtime effect Inferred
- **Description**: `/fhir/search` validates FHIR-style top-level fields with `stripUnknown`, so a client's `params` object is removed and the server receives only `resourceType` (a search runs unfiltered). `/fhir/create` validates the resource as the body while the server expects `{ resourceType, resource }`. The bridge sends `tools/list` and `tools/call` without `initialize`, which SDK 0.5.0 accepted in the probe but later versions may reject. A child exit is not handled: every request waits 30 s and there is no restart. Not a security exposure; the documented routes do not do what their names say.
- **Evidence**:
  - test_result: `GET /tools` returned 200 and 8 tools without an `initialize` call.
  - file: the files above (`fhirSearch`, `fhirResource`, `sendRequest`).
- **Suggested Fix**: Accept the server's argument shape or map FHIR fields into `params`; send `initialize` once at startup; fail pending requests and restart with back-off on child exit.
- **Merged from**: BR-5

#### L-21: `@fhir-mcp/http-bridge` is not marked `private`
- **Area**: Providers & Transport
- **Location**: `packages/examples/http-bridge/package.json`
- **Confidence**: Verified for the missing field; consequence Inferred
- **Description**: The bridge is excluded from the `@fhir-mcp/server` tarball, but it is a workspace member in the `@fhir-mcp` scope at version 1.0.0 without `private: true`. `npm publish --workspaces` would also publish it, with the problems in B-5, H-11, M-31 and M-32. Only the root is private.
- **Evidence**:
  - file: `packages/examples/http-bridge/package.json` (no `private`); command_output: pack listing of 101 files contains no `http-bridge` or `examples` path.
- **Suggested Fix**: Add `"private": true` to the bridge and any other example package.
- **Merged from**: BR-6

#### L-22: Jest runs with `forceExit: true` because the authorization engine leaks a timer
- **Area**: Tests & CI
- **Location**: `packages/mcp-fhir-server/jest.config.js:61`; `src/security/phi-authorization-engine.ts:36`
- **Confidence**: Verified
- **Description**: The config comment says the engine's constructor starts a cleanup timer that is never cleared or `unref()`'d, so Jest would hang. The run printed "A worker process has failed to exit gracefully and has been force exited". The same leak exists in production: every engine instance keeps the process alive (mostly a test and embedder concern, since the server is long-lived). The comment itself says to delete the option once fixed. The rate limiter has the same pattern (L-15).
- **Evidence**:
  - test_result: `A worker process has failed to exit gracefully and has been force exited` in the gate run output.
  - file: `packages/mcp-fhir-server/jest.config.js` (comment block above `forceExit: true`).
- **Suggested Fix**: Call `.unref()` on the interval or add `dispose()`, then remove `forceExit` and the comment.
- **Merged from**: T-4

#### L-23: Lint passes with 142 `no-explicit-any` warnings
- **Area**: Tests & CI
- **Location**: `packages/mcp-fhir-server/src/**` (for example `tools/fhir-tools.ts`, `tools/terminology-tools.ts`, `types/fhir.ts`, `types/phi-types.ts`)
- **Confidence**: Verified for the counts; the rule is Inferred (only the printed tail was inspected)
- **Description**: `eslint src --ext .ts` exits 0 with 0 errors and 142 warnings; every one seen was `@typescript-eslint/no-explicit-any`. Many sit in handler signatures where validated input should become typed input. Build and typecheck are clean. Not a publish blocker.
- **Evidence**:
  - command_output: `142 problems (0 errors, 142 warnings)`.
- **Suggested Fix**: Replace `any` in tool handler signatures with schema-inferred types, then make the rule an error for `src/tools` and `src/security`.
- **Merged from**: T-5

#### L-24: The CI smoke step needs the public internet and runs on three Node versions
- **Area**: Tests & CI
- **Location**: `.github/workflows/ci.yml:57-62`; `test-basic-functionality.js:20-21`
- **Confidence**: Verified for the step; flakiness Inferred
- **Description**: The step calls `hapi.fhir.org` and `tx.fhir.org` three times per run. A third-party outage turns CI red with no code change. The file's comment says it is not the gate, but it is not `continue-on-error`, so it can still block merges if the job is required.
- **Evidence**:
  - file: `.github/workflows/ci.yml:57-62`; `test-basic-functionality.js:20-21`.
- **Suggested Fix**: Move it to a scheduled or manual workflow or add `continue-on-error: true`.
- **Merged from**: CI-8

#### L-25: CI triggers do not cover the integration branch, and the release job builds on Node 20 only
- **Area**: Tests & CI
- **Location**: `.github/workflows/ci.yml:3-7`, `:11-13`; `.github/workflows/release.yml:19-22`; `CHANGELOG.md:8`
- **Confidence**: Verified for the triggers; impact Inferred
- **Description**: `CHANGELOG.md` says remediation lanes live on `integration/phase2`; a push there does not start CI (a pull request into a listed branch does). The matrix includes Node 18 (L-6), while release uses Node 20 only.
- **Evidence**:
  - file: `.github/workflows/ci.yml:3-7,11-13`; `.github/workflows/release.yml:19-22` (`node-version: '20'`).
- **Suggested Fix**: Add the integration branch pattern to `push.branches` or rely on pull-request runs and say so; decide whether Node 18 stays (M-2).
- **Merged from**: CI-9

#### L-26: The release body and artifact do not match a package-based release
- **Area**: Tests & CI
- **Location**: `.github/workflows/release.yml:55-72`, `:79-90`
- **Confidence**: Verified
- **Description**: The body tells users to `git clone`, `npm install`, `npm run build`, `cd fhir-mcp`, `npm start`, not `npx @fhir-mcp/server` or an MCP client config, and hard-codes `cd fhir-mcp`. The artifact uploads `packages/mcp-fhir-server/dist/` as built, so it includes `dist/tests` and source maps (M-1). Neither the Dockerfile image nor the bridge is built or published by any workflow, so B-5 and L-21 are not reachable through CI.
- **Evidence**:
  - file: `.github/workflows/release.yml:55-72,79-90`.
- **Suggested Fix**: After publish, point the notes at the npm package and `server.json` name; upload the `npm pack` tarball as the artifact.
- **Merged from**: CI-10



## Commands Run / Skipped

| Command | Result | Notes |
|---|---|---|
| `git status --porcelain` | Run | Baseline: `?? .kiro/` only (exit 0) |
| `git rev-parse --short HEAD` | Run | `33b90a1` |
| `Test-Path .\server.json` and recursive search for `server.json` outside `node_modules` | Run | `False`; no `server.json` anywhere (task 3.1) |
| `npm pack --dry-run -w @fhir-mcp/server` | Run | Exit 0. Tarball has 1 file (`package.json`, 1.4 kB) because `dist/` does not exist (task 3.1) |
| `npm publish --dry-run -w @fhir-mcp/server` | Run | Exit 0 (dry-run, nothing published). Warned "No bin file found at dist/index.js". Target registry was `https://registry.npmmirror.com`, taken from local npm config (task 3.1) |
| `npm config get registry` / `npm config get @fhir-mcp:registry` | Run | `https://registry.npmmirror.com` / `undefined` |
| `npm view @fhir-mcp/server --registry=https://registry.npmjs.org` | Run | E404: package not published on public npm. This cannot tell whether the `@fhir-mcp` scope exists or who owns it |
| `git remote -v` | Run | `origin` is `https://github.com/xSoVx/fhir-mcp` |
| Directory listing of `packages/mcp-fhir-server` and repo root, plus `grep_search` for `process.env.*`, tool names, doc headings and anchors (task 4.1) | Run | Read-only searches; no shell command needed. The `rg` form from design.md was replaced by the in-agent grep tool as design.md allows |
| `npm audit --omit=dev` (workspace, default registry) | Run, failed | Exit 1: `registry.npmmirror.com` does not implement the audit endpoint (`/-/npm/v1/security/*` returned 404 NOT_IMPLEMENTED). No advisory data from this form (task 5.1) |
| `npm audit --omit=dev --registry=https://registry.npmjs.org` | Run | Exit 1 (vulnerabilities found): 16 total (1 critical, 11 high, 4 moderate). Registry override was used only for this command; no config changed (task 5.1) |
| `npm audit --registry=https://registry.npmjs.org` | Run | Exit 1: 31 total (1 low, 6 moderate, 22 high, 2 critical), including dev tools. `npm audit fix` was not run (task 5.1) |
| `npm run build -w @fhir-mcp/server` in the real workspace | Run, failed | Exit 1: `'tsc' is not recognized`. `d:\dev\fhir-mcp\node_modules` does not exist, so dependencies are not installed here. Nothing was written to the workspace (task 5.1) |
| Isolated build: copy of the repo (without `.git`, `.kiro`, `node_modules`, `dist`) to `%TEMP%\fhir-build-5-1`, then `npm ci --ignore-scripts --registry=https://registry.npmjs.org`, `npm run build -w @fhir-mcp/server`, `npm pack --dry-run -w @fhir-mcp/server`, `npm ls <pkg> -w @fhir-mcp/server --omit=dev --all`, `npm run start:http -w @fhir-mcp/server` | Run | `npm ci` exit 0 (525 packages). Build exit 0. Pack dry-run listed 101 files. All output went to the temp copy; the workspace was not touched. The temp copy is outside the repository and was deleted after the pass (task 5.1) |
| Read-only scans in the workspace for 9-digit, phone-shaped and email-shaped strings (`Get-ChildItem` plus `Select-String`, printing locations and classifications only), a per-topic count of test references, and a summary of the golden `case.json` and `expected.json` fields (task 6.2) | Run | No build, install or test was run in this pass. A first scan script failed on a string-length bug in the review script itself and was re-run; no result from the failed run is used |
| Read-only file reads and `grep_search` over `src/security/*`, `src/tools/*`, `index.ts`, `http.ts`, docs (task 7.1) | Run | No shell command; no build, install or test |
| Rate-limiter probe (task 7.2): copy of `rate-limiter.ts` with its one import replaced by a local constant, placed in a folder under `%TEMP%`, run with `node` (Node 22.21 built-in type stripping). Calls `checkRateLimit` with synthetic ids and prints counts only | Run | Exit 0. Only `rate-limiter.ts` was exercised, not the built server or the middleware. The folder was deleted afterwards (`Test-Path` returned `False`) and `git status --porcelain` still printed only `?? .kiro/`. A first attempt failed because the probe file was not written (an error in the review script, not in the server); no result from it is used |
| Axios behaviour probe (task 8.1): scratch folder under `%TEMP%`, `npm install axios@1.12.0 --registry=https://registry.npmjs.org --ignore-scripts` (the version in `package-lock.json`), then a Node script with three loopback HTTP servers and an axios client built with the same options as `FhirProvider` (`baseURL`, headers incl. a placeholder bearer value, `timeout`). It sent a create-style request with a `../` path, one with a `//host` path, a GET answered by a cross-host 302, a 20 MB response, and a read URL with an `&` inside `elements` | Run | Exit 0. Only axios behaviour was exercised, not the built server or the tool layer. The folder was deleted afterwards (`Test-Path` returned `False`). The first attempt wrote no script (an error in the review script) and a second run was needed; no result from the failed attempt is used. The install resolved `follow-redirects` 1.16.3, which is newer than the lockfile's 1.15.11, so the redirect result is not a test of the shipped version |
| Secret scan (task 8.2): `git ls-files` plus `git ls-files --others --exclude-standard` (111 files; `.claude/`, `.kiro/specs/` and `package-lock.json` excluded), each file searched with `Select-String` for the design.md key/value pattern and for PEM private keys, npm, GitHub, AWS and Slack token shapes, JWTs, bearer literals of 20+ characters, credentials embedded in URLs, and compose default-password expansions. A second script printed only file, line, key name, value length and a placeholder heuristic for each hit | Run | Exit 0. 14 hits in 7 files, classified in pass 6b. No value was printed. `package-lock.json` was excluded because integrity hashes match token shapes; `.claude/settings.local.json` was not scanned (see below) |
| `git log --all -G'<PEM, npm, GitHub, AWS, Slack token patterns>' --oneline` and `git log --all --diff-filter=A --name-only` filtered for `.env`, `.pem`, `.key`, `.npmrc`, `credential` (task 8.2) | Run | 0 matching commits out of 65; no such file was ever added. Read-only history search |
| Read of `.claude/settings.local.json` (shape only: top-level keys and counts) (task 8.2) | Blocked | The agent's tool policy refused to read this local settings file. It is excluded from the secret scan; status Unverified |
| Isolated transport probe (task 8.2): repository copied with `robocopy` to `%TEMP%\fhir-probe-8-2` (without `.git`, `.kiro`, `.claude`, `node_modules`, `dist`), then `npm ci --ignore-scripts --registry=https://registry.npmjs.org`, `npm run build -w @fhir-mcp/server`, `npm run build -w @fhir-mcp/http-bridge`, `npm pack --dry-run -w @fhir-mcp/server`. Two throwaway Node scripts started `dist/http.js` (open mode and with a placeholder `AUTH_TOKEN`) and the bridge `dist/index.js` on loopback ports, with `FHIR_BASE_URL` and `TERMINOLOGY_BASE_URL` pointed at a closed loopback port so no request left the machine. They printed only status codes, header presence and booleans | Run | All exit 0. Pack listing: 101 files, 0 paths containing `http-bridge` or `examples`. The first attempt to write the probe through a PowerShell here-string did not create the file and a second attempt broke the interactive console (review-script errors, not server errors); the probes were then written with the file tool into the temp folder. No result from the failed attempts is used. The temp folder was deleted (`Test-Path` returned `False`) and `git status --porcelain` printed ` M package-lock.json` and `?? .kiro/`, the same state recorded at the end of pass 5b |
| Isolated build and test run (task 9.1): repository copied with `robocopy` to `%TEMP%\fhir-test-9-1` (without `.git`, `.kiro`, `.claude`, `node_modules`, `dist`, `coverage`), then `npm ci --ignore-scripts --registry=https://registry.npmjs.org`, `npm run build -w @fhir-mcp/server`, `npm run typecheck -w @fhir-mcp/server`, `npm run lint -w @fhir-mcp/server`, `npm test -w @fhir-mcp/server`, `npm run test:gate -w @fhir-mcp/server`, `npm run test:coverage -w @fhir-mcp/server` | Run | `npm ci` exit 0; build exit 0; typecheck exit 0; lint exit 0 (0 errors, 142 warnings); test exit 1 (8 failed, 269 passed, 277 total; 2 of 16 suites failed); test:gate exit 0 (8 known failures, 0 regressions); test:coverage exit 1 (global thresholds not met). The copy was made from the workspace as it is now, so it includes the modified `package-lock.json` noted in pass 5b. Failing test names were not re-listed from the log (see T-1). The copy was deleted (`Test-Path` returned `False`) and `git status --porcelain` still printed ` M package-lock.json` and `?? .kiro/`, the same state as before this task |
| `npm run test:e2e`, `npm run test:http` (task 9.1) | Skipped | `test:e2e` runs `scripts/lane-h-e2e.mjs` and `test:http` runs `src/test-http-integration.js`. Neither was run: `test:http` calls `npm install eventsource node-fetch` at runtime (DB-5), and both start servers. Not part of the commands the task names. Their results are not cited anywhere |
| Read-only checks for task 9.2: full reads of `ci.yml` and `release.yml`, `Test-Path` on `test-basic-functionality.js`, `test-baseline.json` and `scripts/release.sh`, `Select-String` over `CHANGELOG.md`, workflow files and `scripts/release.sh`, `git status --porcelain` | Run | No workflow, build or test was run. Root `npm run lint` and `npm run typecheck` (the CI forms) were not executed and are Unverified (task 9.2) |

## Sources Consulted

Fetched via `web_fetch` on 2026-11-26 (task 2.1). All are official MCP Registry docs; the docs mark the registry as "in preview", so requirements may change.

- Quickstart: https://modelcontextprotocol.io/registry/quickstart (also served as `.md`)
- Package types and ownership verification: https://modelcontextprotocol.io/registry/package-types.md
- Authentication and namespaces: https://modelcontextprotocol.io/registry/authentication.md
- Versioning: https://modelcontextprotocol.io/registry/versioning.md
- GitHub Actions automation: https://modelcontextprotocol.io/registry/github-actions.md
- Docs index (used to locate pages): https://modelcontextprotocol.io/llms.txt

Not fetched: `registry/remote-servers.md` (remote publishing is out of scope for an npm stdio package), `registry/faq.md`, `registry/moderation-policy.md`, and the `server.json` JSON schema file itself. The `server.json` field list in B-1 comes from the doc examples, not from the schema, so it is Verified for what the docs show and Unverified for any field the schema may additionally require.

Other evidence sources (not fetched as documents): `npm audit` output from the npmjs advisory database, including advisory ids GHSA-w48q-cv73-mx4w and GHSA-6prh-2h8m-c8cw for `@modelcontextprotocol/sdk`; `npm view` output for current package versions; the IL-Core canary provenance as stated in a source comment (the specification itself was not fetched). General-knowledge statements not checked against live sources are labelled Inferred where they appear (Node 18 end of life, OWASP guidance on `X-XSS-Protection`, FHIR optionality of `expansion.contains`, status of the archived `actions/create-release` and `actions/upload-artifact` v3).
