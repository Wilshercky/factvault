# Agent & Contributor Guidelines (`factvault`)

## Clean-Room & Safety Boundaries

- **Clean-room discipline (`UrhG §69b`):** Author all code, documentation, and fixtures strictly from scratch inside this repository. Never copy code, documentation, or git history from external or private repositories.
- **No sensitive or machine-local data:** Never commit credentials, API keys, webhook URLs, `.env*` files, private keys, database files, or OS user home paths.
- **Public-research-only scope:** `factvault` is deterministic research-record tooling only, never investment advice. Vaults and fixtures must contain zero portfolio balances, share counts, cost basis, tax lots, portfolio weights, account identifiers, broker/exchange names, or real issuer tickers.
- **Synthetic fixtures only:** Use exclusively 100% synthetic issuer fixtures — `acme-corp` (`ACME Corp`, US `us-gaap` / `USD` / quarterly `120d` SLA) and `nordic-ind` (`Nordic Industrial SA`, EU `ifrs` / `EUR` / semi-annual `210d` SLA).
- **Private-first lifecycle:** Keep the repository private through the `v0.1.0` pre-public clean-room audit. Never change repository visibility programmatically.

## Architecture & Domain References

Read these before changing domain models, vault layout, or evaluation behavior:

- `README.md` — Project overview, CLI contract, synthetic examples, and `M0`–`M5` vertical build ladder.
- `GLOSSARY.md` — The 9 canonical domain terms and anti-terms (`World`, `Fact`, `Disputed Claim`, `Entity`, `Lens`, `Decimal Check`, `Check Breach`, `Provenance Tier`, `Check State`).
- `docs/adr/0001-split-mutability-public-vault.md` — Split-mutability vault layout and public-research-only invariant.
- `docs/adr/0002-sha256-human-gated-checks.md` — Canonical SHA-256 `spec_hash` approvals, `TAMPER_OR_UNAPPROVED`, and human breach review.
- `docs/adr/0003-zero-dep-node-bigint-decimal-engine.md` — Zero-dependency Node `>=22` ESM runtime, `BigInt` exact-decimal engine, bounded non-executable AST DSL, and fail-closed semantics.

## Engineering Rules

- **Zero dependencies:** No runtime or development npm packages (`dependencies`, `devDependencies`, `optionalDependencies`, and `peerDependencies` must remain absent from `package.json`, and no `node_modules/` or lockfiles may be committed). Use Node `>=22` ESM built-ins only (`node:fs`, `node:path`, `node:crypto`, `node:child_process`, `node:test`, `node:assert`, `node:url`, `node:os`).
- **Exact decimals only:** Never use IEEE-754 JavaScript `Number` for financial values, thresholds, or ratios. All monetary and metric arithmetic must go through the audited `BigInt` decimal module.
- **No dynamic execution:** Never use dynamic code evaluation or runtime function construction. Rules must evaluate through a bounded, non-executable AST DSL.
- **Offline CI and tests:** Never perform live network calls in CI or tests (no HTTP/HTTPS/socket client calls in `src/`, `bin/`, or `test/`). Use isolated temporary directories for filesystem tests and clean them up after each test.
- **Fail closed:** Missing, stale, mismatched (currency or accounting basis), malformed, divide-by-zero, or unapproved inputs must never pass silently (`STALE`, `INCOMPLETE`, or `TAMPER_OR_UNAPPROVED`).

## Git & Pull Request Workflow (Option A)

- Always work on a dedicated feature branch branched from `main`.
- Never push directly to `main`, never force-push, and never auto-merge Pull Requests.
- Keep commits focused, reference the milestone issue (e.g. `Closes #1`), and wait for `Offline CI` on Node 22 to pass before requesting merge.

## Issue Workflow Labels

Use these canonical triage labels on issues:

- `needs-triage` — New issue awaiting initial scoping and prioritization.
- `needs-info` — Blocked pending clarification or missing reproduction details.
- `ready-for-agent` — Scoped and ready for automated implementation.
- `ready-for-human` — Ready for human review, decision, or sign-off.
- `wontfix` — Out of scope or intentionally declined.

## Review Policy

- **High-risk milestones (`M1`, `M2`, `M3`):** Require an independent blind review in addition to CI verification.
- **Standard milestones (`M0`, `M4`, `M5`):** Require a completed two-axis code review covering both the **Standards axis** (zero-dep hygiene, fail-closed guards, portability, clean-room compliance) and the **Spec axis** (full alignment with the milestone contract and ADRs).

## Standard Verification Commands

```sh
make lint   # Syntax-checks all .mjs files and runs scripts/clean-room-guard.mjs
make test   # Runs offline node --test suite (test/*.test.mjs)
make check  # Runs make lint followed by make test
```
