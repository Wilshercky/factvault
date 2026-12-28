# ACME Corp

Synthetic US industrial peer to [[nordic-ind]].

## Thesis Summary

- Reporting regime: `us-gaap` in `USD` on a quarterly cadence (`120d` freshness SLA).
- Primary leverage guardrail tracks `net_debt / ebitda` strictly from primary XBRL filings.

## Decimal Checks

<!-- cli:checks:start -->
| Check ID | State | Note |
| :--- | :--- | :--- |
| `acme-net-debt-ratio` | PENDING | Initial fixture snapshot |
<!-- cli:checks:end -->

## Operator Notes

- Q3 2026 revenue was restated via `acme-2026q3-rev-v2` superseding `acme-2026q3-rev-v1`.
- Secondary press commentary stays quarantined in `world/claims/acme-corp.jsonl`.
