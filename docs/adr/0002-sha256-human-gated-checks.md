# ADR-0002: SHA-256 Human-Gated Decimal Checks

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

In automated research tooling, silently mutating a thesis threshold or allowing an unreviewed script or agent to activate numeric criteria undermines the entire purpose of pre-committed invalidation rules. Similarly, treating a triggered numeric threshold as an automatic "thesis broken" verdict or trade trigger conflates deterministic data detection with human judgment.

## Decision

Gate every `active` `Decimal Check` behind a cryptographic human approval record and keep breach resolution strictly human-driven:

1. **Explicit Check Lifecycle:** Every check in `checks/<id>.checks.json` carries a lifecycle state: `proposed`, `active`, `paused`, or `retired`. Only `active` checks are evaluated during `factvault check`.
2. **Canonical SHA-256 `spec_hash`:** Before a check can become `active`, `factvault check activate <dir> <check-id> --ref <approval-ref>` serializes the check specification into a deterministic canonical representation and computes its SHA-256 `spec_hash`.
3. **Append-Only Approval Log:** Activation appends an immutable entry to `state/approvals.jsonl` containing the check ID, canonical SHA-256 `spec_hash`, `approver`, `approval_ref`, and timestamp, then flips the check state to `active`.
4. **Fail-Closed Integrity Verification (`TAMPER_OR_UNAPPROVED`):** On every evaluation run, `factvault check` recomputes the canonical SHA-256 `spec_hash` of each `active` check and verifies that a matching approval entry exists in `state/approvals.jsonl`. If an active check has been edited without re-approval, or lacks a matching approval record, the evaluator fails closed with `TAMPER_OR_UNAPPROVED` rather than evaluating silently.
5. **Breach Raises a Review Candidate Only:** When a verified `active` check fails against newly verified `World` Facts (for example, `nordic-ind` reporting a margin below its active threshold), the evaluator records `Check State = BREACH`. A `Check Breach` **raises a candidate for human review only** — it never automatically marks a thesis broken and never emits a buy or sell signal.
6. **Human Breach Review Log:** Humans record their judgment via `factvault breach confirm|dismiss|clear <dir> <check-id> --note <text>`, appending an auditable entry to `state/breach-reviews.jsonl`.

## Consequences

- **Positive:** Any unauthorized or accidental drift in an active check specification is caught deterministically before evaluation; thesis changes leave a verifiable approval trail; human judgment remains the sole authority for declaring a thesis broken.
- **Trade-off:** Legitimate threshold revisions require an explicit re-approval step (`factvault check activate ... --ref ...`) before the revised check evaluates.
