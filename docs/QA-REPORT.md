# FHIR-MCP Server — Test and QA Status

**Branch:** `integration/phase2`
**Method:** `npm run test:gate` in `packages/mcp-fhir-server`, which runs the jest suite and checks the result against `test-baseline.json`.

## Summary

This report quotes no test counts. Counts go stale on every commit; run `npm run test:gate` for the current result.

| | |
|---|---|
| **Quality gate** | Expects zero failing tests. `test-baseline.json` `knownFailures` is empty. |
| **Audit findings** | Issues 1 to 3 are fixed. Issue 4 (is a top-level `id` a direct identifier) is undecided; see [SECURITY.md](SECURITY.md#4-open-design-question-is-a-logical-id-a-direct-identifier). |
| **Assessment** | Pre-production. Read [SECURITY.md](SECURITY.md) before deploying against real patient data. |

## Scope of this report

Earlier revisions carried "19/19 tests passed (100% success rate)" and "Test Coverage: 100%". Those figures are withdrawn: the jest suite could not execute at all under ESM until lane A repaired the runner. The full record of what was withdrawn and why is in [CHANGELOG.md](../CHANGELOG.md).

One lesson from that episode is worth keeping in front of whoever reads this next. The earlier report's headline result was a CRITICAL bug "fixed" by changing `'birthDate'` to `'birthdate'` in an audit denylist. The denylist was the leak: it covered a handful of keywords and nothing else, so a live run against a real FHIR server wrote given names, family names and a national identifier into the audit log in clear text. Redacting `birthdate` correctly is precisely what made the control look like it was working. The denylist has since been replaced with a recursive structural allowlist. A control verified only against the cases it already knows about will pass every time.

## The baseline gate

`scripts/check-test-baseline.mjs` enforces `test-baseline.json` in **both** directions:

- a test that fails and is not listed → CI fails (regression)
- a test that is listed and now passes → CI fails (prune the entry)

The second direction is what prevents the file from degrading into a blanket suppression. Remove an entry in the same commit as its fix. The file currently lists nothing, and its comment records the policy decision about a bare top-level `id` (an `Organization` carrying only an `id` classifies as `MINIMAL`).

## What is actually covered

The jest suites run against `src/` via ts-jest. The PHI-specific ones are the useful security artifact:

| Suite | Covers |
|---|---|
| `phi-canary.test.ts` | One planted canary value traced through every element a FHIR resource can hide an identifier in; asserts the leaky path ran before asserting the leak is closed |
| `phi-reidentification.test.ts` | Uniform `id` / `Reference.reference` tokenization across clinical types |
| `phi-fail-closed.test.ts` | Guard construction and denial paths |
| `phi-authz-invariant.test.ts` | Structural invariant: any `allowed: true` at IDENTIFIABLE+ carries a non-empty rule set |
| `phi-authz-canary.test.ts` | Role × mode × PHI-level sweep against the canary |
| `phi-masking-nested.test.ts` | `contained[]` and `Bundle.entry[].resource` recursion |
| `phi-masking-pseudonym.test.ts` | `PT_` token derivation and stability within a session |
| `phi-protection.test.ts` | Classification and end-to-end integration |
| `golden-corpus.test.ts` | Replayed golden files; the corpus records no leak, and any `true` in `canaryLeaks` is a regression |
| `security-integration.test.ts` | Validation, rate limiting, headers, middleware |

The directory holds more suites than this table lists (providers, HTTP transport, audit logger, startup configuration and others). Plus standalone scripts outside jest: `scripts/lane-g-authz-leak-probe.mjs`, `scripts/lane-g-runtime-leak-probe.mjs`, `scripts/lane-h-e2e.mjs`, `test-basic-functionality.js`, `manual-qa-test.js`, `tests/e2e/test-fhir-mcp.js`.

## What is not covered

- **Coverage figures are not quoted here.** Thresholds are enforced per directory in `jest.config.js`; read the current run for numbers.
- **The suite does not test the deployed artifact.** Jest runs against `src/`; `package.json` `main`/`bin`, `npm start`, `npm run start:http` and the Dockerfile all consume `dist/`, which is gitignored. A green run says nothing about a stale `dist/`. Run `npm run build` before testing runtime behaviour.
- No penetration testing, container scanning or formal dependency review results are recorded on this branch.

## Security issues found by the live audit

1. **`resourceIdHash` was reversible - fixed** (lane J, commit `4b5ba63`). The hash is now a keyed HMAC-SHA256 with an `AH_` prefix, with a regression test asserting it differs from the old truncated `sha256`.
2. **Free text unmasked on several clinical types - fixed** (lane J, commit `4b5ba63`). Free-text elements are covered by a global rule applied to every resource type.
3. **`resourceType` echoed into audit logs - fixed** (lane J, commit `4b5ba63`). The value passes through `AuditLogger.safeResourceType()`.
4. **Is a top-level `id` a direct identifier - undecided.** The classifier currently treats it as not identifying; the maintainer has not ratified that.

## Assessment

**Pre-production.** The remediation lanes closed a substantial set of real leaks and built the harness (canary fixtures, golden corpus, enforced baseline) that makes the remaining ones visible. Logs written by a build that predates the issue 1 fix hold recoverable ids and should be treated as PHI-bearing.

Before any deployment against real patient data:

1. Decide and record the issue 4 policy.
2. Set `AUDIT_HASH_KEY` if you need audit hashes comparable across restarts.
3. Point `FHIR_BASE_URL` at your own server; do not use the public demo with real data.
4. Add a `dist/`-freshness check to your pipeline so a stale build cannot pass as a tested one.
