# Maintainer Checklist: publish confirmations

Items here need a person. The automated checks run with `npm run verify:publish`, and their tests with `npm run test:publish-readiness`. Record each answer in the pull request description. Never write an identifier, token or password value into this file, the pull request or a commit message.

Nothing in this repository rewrites git history. History cleanup (item 5) is done by the Maintainer, outside this task.

## Automated (run first)

- [ ] `npm run build`, then `npm run verify:publish` exits 0. It covers: tarball contents, version and name agreement across `package.json`, `server.json` and `mcpName`, no identifier-, phone- or credential-like strings in tracked files, and `.claude/settings.local.json` untracked and ignored (Req 13.3, 13.4).
- [ ] `npm run test:publish-readiness` passes.

## Identity, namespace and rights

1. [ ] **GitHub namespace (Req 13.2, B-2).** Confirm which GitHub user or organisation authenticates to the Registry. Set `mcpName` in `packages/mcp-fhir-server/package.json` and `name` in `server.json` to `io.github.<that account>/fhir-mcp`. Choose the auth method: PAT or GitHub OIDC for an organisation namespace. Run `node scripts/sync-manifest-version.mjs --check`.
   Answer: ______
2. [ ] **npm scope and ownership (Req 13.1, M-4).** Confirm the `@fhir-mcp` scope exists and the publishing account holds publish rights, for example `npm access list packages` and `npm org ls` from that account. If not, rename the package and update `server.json` `packages[0].identifier`.
   Answer: ______
3. [ ] **`NPM_TOKEN` environment secret.** Confirm `NPM_TOKEN` is set as a secret on the protected `mcp-registry-publish` environment (not a repository-wide secret), that it is an automation or granular token limited to publishing this package, and that the environment has required reviewers. The release workflow reads it as `secrets.NPM_TOKEN`. Do not paste the token anywhere.
   Answer: ______
4. [ ] **Registry URL (Req 13.7, M-3).** The publishing machine or runner uses `https://registry.npmjs.org` (check `npm config get registry`; `publishConfig` also sets it).
   Answer: ______

## Data and secrets hygiene

5. [ ] **History cleanup of the previously committed identifier (Req 13.5, 7.13, M-15).** State whether the 9-digit value that was committed in a source comment (and a hash prefix next to it) belonged to a real person. Record only "real" or "not real".
   - If **not real**: record that and stop.
   - If **real**: remove it from all git history before the first publish, using a history-rewriting tool of your choice on a fresh clone, then force-push per your branch policy, and ask collaborators to re-clone. Also check forks, open pull requests, CI logs and caches. Treat the person's identifier as disclosed and follow your privacy-incident process. After cleanup, `npm run verify:publish` must still pass.
   Answer (real / not real): ______
6. [ ] **Redis default password is public.** Any default Redis password that was ever committed (compose file, docs, history) is public. Treat it as compromised: no deployment may reuse it, and any instance that used it must rotate. Confirm the compose file and docs now take the password from the environment with no default, and that no running instance uses the old one.
   Answer: ______
7. [ ] **MAINTAINER ACTION: untrack `.claude/settings.local.json` (Req 13.3, 13.4, L-5).** Inspect it first (no token or private path may be published from history). Then run `git rm --cached .claude/settings.local.json` and commit. The entry is already in `.gitignore`. `npm run verify:publish` stays red on this one check until you do; the script never runs the command itself.
   Answer: ______
8. [ ] **`package-lock.json` (Req 13.6).** Decide whether the change seen in the review is intentional. If not, `git checkout -- package-lock.json`.
   Answer: ______
9. [ ] **Secret scanning with push protection** is enabled on the repository (Settings, Code security).
   Answer: ______

## Policy decisions

10. [ ] **Organization and issue 4 policy.** Decide whether a top-level logical `id` is a direct identifier, and so whether `Organization` stays MINIMAL. The current test records the decision that a top-level `id` is not a direct identifier. Confirm or change it, then update `docs/SECURITY.md` section 4, `docs/QA-REPORT.md` and the README Security Phase 1 line so none still says "undecided".
    Decision: ______  Approver: ______

## Registry and repository settings

11. [ ] **`server.json` schema (Req 13.8, B-1).** Fetch the schema named in `$schema` and confirm the required fields. Run `mcp-publisher validate` at the pinned version.
    Answer: ______
12. [ ] **Registry docs re-check (Req 13.9, B-1).** The Registry is in preview. Re-read the quickstart, package types and authentication pages listed in `.kiro/specs/mcp-registry-publish-review/review-report.md` on publish day. Note any change.
    Answer: ______
13. [ ] **`GITHUB_TOKEN` and branch protection (Req 13.10, M-35).** Default workflow permission is read-only. `main` is protected (required reviews and status checks, no force-push unless item 5 needs a one-time exception). The `mcp-registry-publish` environment is restricted to tags.
    Answer: ______

## One-time local runs (Req 13.11)

Record pass or fail and the date for each.

- [ ] `npm run lint` (root, CI form): ______
- [ ] `npm run typecheck` (root, CI form): ______
- [ ] `npm run test:e2e -w @fhir-mcp/server`: ______
- [ ] `npm run test:http -w @fhir-mcp/server`: ______

## Sign-off

Maintainer: ______  Date: ______
