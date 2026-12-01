# Architecture Selection: mcp-registry-publish-remediation

Scope: the runtime of `@fhir-mcp/server` (Requirements 3 to 7, 9.12 and 12). Requirements 1, 2, 8, 10, 11, 13, 14 and 15 are packaging, pipeline and process work with no component allocation.

## Recommended Architecture: Staged tool pipeline with one composition root (Candidate A)

### Rationale
Candidate A has the lowest information-flow density (16.4% against 23.6% and 25.0%) and the smallest largest-state-owner (16.7% against 25.0% and 41.7%), with zero synchronous cycles. Its main gain is not in the metrics: gate, mask and audit become one runner that every tool passes through, so call sites that must repeat that discipline drop from eight handlers to one. The trade-off is a larger refactor than Candidate B and 11 components against 8 or 9.

### Components
| Component | Owned State | Responsibility |
|-----------|-------------|----------------|
| TA Transport adapters | session registry | stdio entry, HTTP listener, Host/Origin, headers, token fingerprint |
| CR Composition root | parsed config, startup flags | one `createCore()` used by both entry points; all startup validation |
| PL Pipeline | connection and request context | ordered stages, traceId, events to audit |
| TX Tool executors | none | eight handlers reduced to "call upstream, shape reply" |
| ID Identity and authorization | principal | scopes to permissions; the only authorization decision |
| RP Resource policy | R4 catalog (static) | `levelOf()`, `isWritable()`, restricted-ness; the only place that reads the matrix |
| VA Validation | none | one schema set for arguments, search params, equality, body limits |
| RL Rate limiting | rate counters, suspicion map | scoring, time-limited blocks, bounded maps, typed denial reason |
| UP Upstream gateway | upstream clients | providers, url-safety, client limits, fixed error classes |
| MK Masking | classifier cache, pseudonym maps | classifier and masking passes; no authorization logic |
| AU Audit | seq, bootId, HMAC chain | logger, field allow-lists, chain, key checks |

### Information Flow
| From \ To | TA | CR | PL | TX | ID | RP | VA | RL | UP | MK | AU |
|-----------|----|----|----|----|----|----|----|----|----|----|----|
| TA | | | -> | | -> | | | | | | -> |
| CR | -> | | | | | | | | | | -> |
| PL | | | | -> | -> | | -> | -> | | | -> |
| TX | | | | | -> | -> | | | -> | -> | |
| ID | | | | | | -> | | | | | |
| VA | | | | | | -> | | | | | |
| MK | | | | | | -> | | | | | |
| AU | | | | | | -> | | | | | |

18 edges, no callbacks, no cycles. RP is a pure-data hub.

### Requirement Allocation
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

### Key Design-Induced Invariants
- TX never receives raw arguments, a raw principal or unmasked upstream data: PL passes only validated input and returns only masked output.
- RP is the only reader of the R4 catalog. A level lookup anywhere else is a defect, and a unit test fails if `RESOURCE_PHI_MATRIX` is imported outside RP.
- ID is the only authorization authority. MK decides what to mask, never who may read.
- CR is the only place that reads environment variables, so unsafe config stops the process before any listener or upstream call.
- Every tool is registered once, with name, permission, schema and executor, and `tools/list` and dispatch both derive from that one record.

### Alternatives Considered
| Candidate | Strength | Weakness | Why Not Selected |
|-----------|----------|----------|-----------------|
| B Domain-aligned modules (today's layout plus an extracted catalog) | Smallest change and least review; matches how the code is discussed | Gate, mask and audit stay a discipline repeated in eight handlers; cross-cutting invariants 66.7% | Leaves the structural cause of the earlier gate and masking findings in place |
| C Hexagonal core with a state store and audit sink | Only option that lets sessions, rate counters and the audit chain move out of process or survive restart; pure domain code | The store owns 41.7% of state, highest flow density (25.0%), more indirection | The product is one deployment with one service identity; the scale-out benefit is not a current goal. Revisit if multi-instance HTTP is wanted |

### Metrics Summary
| Metric | Selected (A) | Alt B | Alt C |
|--------|--------------|-------|-------|
| Cross-cutting reqs % | 54.5 (12 of 22) | 54.5 (12 of 22) | 54.5 (12 of 22) |
| Cross-cutting invariants % | 58.3 (7 of 12) | 66.7 (8 of 12) | 58.3 (7 of 12) |
| Flow density | 16.4% (18/110) | 23.6% (17/72) | 25.0% (14/56) |
| God object score | 16.7% | 25.0% | 41.7% |
| Sync cycles | 0 | 0 | 0 |
| Max fan-in | 5 (RP) | 5 (CAT, AUD) | 4 (ST) |
| Max fan-out | 5 (PL) | 5 (TLS) | 5 (AP) |
| Evolvability cost (6 scenarios) | 2.0 | 2.0 | 1.5 |
| Evolvability cost without the scale-out scenario | 1.6 | 1.6 | 1.6 |
| Call sites repeating gate, mask, audit discipline | 1 | 8 | 1 |

Cross-cutting requirements are identical because the same clauses touch a catalog, a context or a store in every design. The differences are in invariants, density, state concentration and enforcement sites. C's evolvability lead comes only from the scale-out scenario. The allocation is a judgement; counts can shift by one or two items.

## Findings in the current code (checked against the repository)

| # | Finding | Evidence | Impact |
|---|---------|----------|--------|
| F1 | Two composition roots and two dispatchers | `index.ts` and `http.ts` each build providers, guard, middleware, identity, audit and both tool classes, and each defines `setupHandlers`, the tool list and the "Unknown tool" default | A fix in one entry point can miss the other (the `phi_strict` override already had to be applied twice) |
| F2 | Gate, mask and audit are repeated per handler | eight handlers call `this.gate(...)`, then mask and audit themselves | A new tool can omit a step; invariants I1, I2, I6 rest on review |
| F3 | The level lookup `matrix[type] or RESTRICTED` is written in six places | classifier (twice), masking engine, `fhir-tools.ts`, audit logger, gate | A change to fail-closed behaviour must be made six times |
| F4 | Two authorization authorities | the gate checks permissions; `PHIAuthorizationEngine` also grants on `admin:*`, `admin` role and `phiAccessLevel` | Not reachable today (the identity module never sets roles), but it is a latent second path |
| F5 | Two validation systems | zod in the gate, plus Joi-based `InputValidator` (658 lines) behind the middleware; both hold type and param rules | Rules can disagree; `joi` is still a production dependency |
| F6 | Tool JSON schemas are hand-written next to zod schemas | `inputSchema` in eight places, zod in `schemas.ts` | The published tool contract can drift from what is enforced |
| F7 | Large mixed-concern modules | `phi-masking-engine.ts` 1798 lines, `audit-logger.ts` 824 | Hard to review; a change to one pass risks the others |
| F8 | `SecurityMiddleware` bundles validation, rate limiting, headers, stats, `updateConfig`, `reset` | 524 lines, wide interface | Headers belong to the transport; the rest is a stage |
| F9 | Dead emergency code | `isEmergencyAccess` and the `emergency` rate bucket remain, nothing sets them | Misleading to readers and auditors |
| F10 | Rate-limit denial is indistinguishable from a policy denial | both reply `Access denied` | Operators and clients cannot tell a throttle from a missing grant |
| F11 | HTTP still uses the deprecated SSE transport | `SSEServerTransport` in `http.ts` | Recorded as a deviation; localized to TA in this design |

## Recommended improvements, in order

Each step keeps the full test suite green and can ship alone.

1. **Single resource policy (F3, F4).** Add `levelOf(type)`, `isWritable(type)` and `requiredReadGrant(type)` to the catalog module and replace the six lookups. Add a test that fails when `RESOURCE_PHI_MATRIX` is imported outside the catalog. Remove the `admin:*`, `admin` role and `phiAccessLevel` grants from the authorization engine so the gate is the only authority. Low risk, high value.
2. **One composition root (F1).** Extract `createCore(config)` returning the providers, guard, middleware, identity, audit and tools. `index.ts` and `http.ts` call it and only differ in transport and identity binding. Delete the duplicate `setupHandlers` and tool lists.
3. **Tool registry (F2, F6).** Describe each tool once as `{name, permission, schema, executor}`. Generate `tools/list` JSON schemas from the zod schema, and have dispatch and the gate read the same record. A new tool is then one entry.
4. **Pipeline runner (F2).** Move gate, rate limit, validation, mask and audit emission into one runner that calls the executor. Handlers shrink to "call upstream, shape the reply". A structural test asserts every registered tool runs through the runner.
5. **Typed denial reasons (F10).** Let the rate-limit stage return a distinct fixed message (for example "Rate limit exceeded, retry later") while other denials stay `Access denied`. The audit record already carries the reason code.
6. **One validation system (F5).** Fold the search-param, body-limit and type-equality rules into the zod schemas, then remove `InputValidator`'s Joi path and the `joi` dependency. Do this after step 3 so the schemas are the single source.
7. **Split the large modules (F7, F8).** Turn masking passes into small named files with one rule table each (structural, identifier, free text, id-shaped strings, safe harbor). Split the audit logger into record shaping, key and chain handling, and the sink. Move the security-header manager into the transport.
8. **Remove dead emergency code (F9)** and update the docs.
9. **Later, only if needed:** a `StateStore` interface for sessions, rate counters and the audit chain head, with the in-memory implementation as the default. This is Candidate C's useful part and costs little once steps 2 to 4 are done. Streamable HTTP (F11) then lands inside TA.

Steps 1 to 3 give most of the risk reduction for the least change.

## Not covered
- Packaging, release pipeline and documentation requirements.
- Performance and concurrency under load; the metrics are structural only.
- The HTTP bridge example, which is a separate package.
