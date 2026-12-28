# FactVault Rules

This directory is a split-mutability `factvault` public research vault.

## Split-Mutability Layout

- `world/entities/<id>.json` — Canonical entity identity records.
- `world/facts/<id>.jsonl` — Append-only primary-source verified facts (`primary_xbrl` or `primary_ir_extracted`; restatements append with `supersedes`).
- `world/claims/<id>.jsonl` — Quarantined disputed claims (secondary commentary or unverified items; never read by check evaluation).
- `checks/<id>.checks.json` — Declarative exact-decimal check specifications (`proposed`, `active`, `paused`, `retired`).
- `lens/entities/<id>.md` — Obsidian research notes with `[[wikilinks]]`, human-owned `## Operator Notes`, and CLI output fenced between `<!-- cli:checks:start -->` and `<!-- cli:checks:end -->`.
- `state/approvals.jsonl` — Append-only SHA-256 human approval audit log.
- `state/breach-reviews.jsonl` — Append-only human breach review log (`confirm`, `dismiss`, `clear`).
- `state/last-run.json` — Latest deterministic evaluation summary.

## Public-Research-Only Contract

- Store public, primary-source research records and declarative thesis rules only.
- Never store private holdings, personal ledgers, private credentials, local database artifacts, or machine-local home paths in this vault.
- All financial figures and check thresholds must be canonical exact-decimal strings (never floating-point numbers).
- Run `factvault lint <vault-dir>` to verify all four fail-closed vault guards before committing changes.
