# Nordic Industrial SA

Synthetic EU industrial peer to [[acme-corp]].

## Thesis Summary

- Reporting regime: `ifrs` in `EUR` on a semi-annual cadence (`210d` freshness SLA).
- Primary margin guardrail tracks `ebit / revenue` from primary issuer half-year reports with verbatim source locators.

## Decimal Checks

<!-- cli:checks:start -->
| Check ID | State | Note |
| :--- | :--- | :--- |
| `nordic-ebit-margin` | PENDING | Initial fixture snapshot |
<!-- cli:checks:end -->

## Operator Notes

- H1 2026 EBIT margin (`0.07`) fell below the `0.10` floor; human breach review is recorded in `state/breach-reviews.jsonl`.
- Keep all cross-peer comparisons with [[acme-corp]] strictly separated by currency (`EUR` vs `USD`) and accounting basis (`ifrs` vs `us-gaap`).
