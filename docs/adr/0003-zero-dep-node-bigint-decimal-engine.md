# ADR-0003: Zero-Dependency Node `>=22` `BigInt` Exact-Decimal Engine

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Financial figures and ratio thresholds suffer subtle precision loss under IEEE-754 binary floating-point arithmetic (`0.1 + 0.2 !== 0.3`). At the same time, pulling third-party npm packages into a security-sensitive local CLI expands the supply-chain attack surface and breaks offline reproducibility. Finally, evaluating user-authored check expressions via dynamic JavaScript execution introduces code-injection risks.

## Decision

Implement the `factvault` CLI and check evaluator with strict runtime, arithmetic, and evaluation invariants:

1. **Zero-Dependency Node `>=22` ESM Runtime:** Ship zero runtime or development npm dependencies. Use Node.js `>=22` ESM built-in modules only (`node:fs`, `node:path`, `node:crypto`, `node:child_process`, `node:test`, `node:assert`, `node:url`, `node:os`). All unit tests and CI runs execute completely offline with zero live network calls.
2. **Audited `BigInt` Exact-Decimal Module:** Represent all monetary figures, ratios, and thresholds using a dedicated `BigInt`-backed exact-decimal implementation with explicit scale and deterministic rounding rules. Strictly reject IEEE-754 JavaScript `Number` inputs for financial values (`0.1 + 0.2 === 0.3`). Division by zero never returns `Infinity` or `NaN`; it fails closed to `INCOMPLETE`.
3. **Bounded Non-Executable AST DSL:** Express `Decimal Check` formulas and comparisons as a bounded, declarative, non-executable JSON AST evaluated by a pure recursive interpreter. Dynamic code execution (such as `eval` or `new Function`) is strictly forbidden and enforced by CI guards.
4. **Strict Currency, Accounting-Basis, Provenance, and Freshness Guards:**
   - **Provenance Tier:** Only verified `World` Facts with `provenance_tier` of `primary_xbrl` or `primary_ir_extracted` (with verbatim source locator metadata) may feed an evaluation. `Disputed Claim` records in `world/claims/` are never read by the evaluator.
   - **Currency Match:** Inputs combined or compared in a check must share an identical currency (e.g. `acme-corp` in `USD`, `nordic-ind` in `EUR`). Mixing currencies (such as `EUR` vs `USD`) fails closed to `INCOMPLETE`.
   - **Accounting Basis Match:** Inputs must match the required accounting basis (`us-gaap`, `ifrs`, or `non-gaap`). Mixing bases (such as `us-gaap` vs `non-gaap`) fails closed to `INCOMPLETE`.
   - **Freshness SLAs:** Enforce issuer-cadence freshness limits — **`120d`** for US quarterly reporting (e.g. `acme-corp`) and **`210d`** for EU semi-annual reporting (e.g. `nordic-ind`). Expired filings fail closed to `STALE`.
5. **Fail-Closed 4-State + Integrity Semantics:** Every evaluation resolves deterministically to `PASS`, `BREACH`, `STALE`, or `INCOMPLETE` (or `TAMPER_OR_UNAPPROVED` when integrity verification fails). Any missing, malformed, ambiguous, mismatched, or divide-by-zero input fails closed to `INCOMPLETE` rather than passing.

## Consequences

- **Positive:** Deterministic, reproducible offline execution across machines and CI; zero supply-chain dependency risk; exact financial arithmetic with zero floating-point drift; safe evaluation of declarative rules without arbitrary code execution.
- **Trade-off:** The `BigInt` decimal module and AST interpreter must be authored and thoroughly unit-tested in-repo (`M1` and `M3`) rather than delegated to external packages.
