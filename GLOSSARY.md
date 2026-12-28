# Domain Glossary

Canonical domain terminology for `factvault`. Use these exact terms across code, schemas, documentation, and vault files, and avoid the listed anti-terms.

## Canonical Terms

### **World**
The public ledger of cited, verifiable facts, reported financial figures, and entity relationships extracted from primary sources.
*Avoid: database, notes, opinions*

### **Fact**
A single dated, primary-source-cited assertion or reported figure in the World, immutable once verified and updated only by a superseding record.
*Avoid: data point, estimate, unverified claim*

### **Disputed Claim**
An unverified, conflicting, or non-primary assertion (such as news, commentary, or web clippings) tracked outside verified Facts and never eligible as input to a Decimal Check.
*Avoid: fact, rumor*

### **Entity**
A canonical company, issuer, protocol, product, or macro indicator anchored to a verified identity map so World Facts and Lens pages attach to the right subject across listings.
*Avoid: ticker, symbol*

### **Lens**
The living, public, portfolio-agnostic Markdown wiki of research theses, peer comparisons, sector maps, and invalidation criteria built on top of World Facts.
*Avoid: journal, trade plan, portfolio note*

### **Decimal Check**
A deterministic, 0-LLM numeric rule attached to a Lens thesis that evaluates exact-decimal World figures (or derived ratios) against an explicit threshold to flag milestone or invalidation conditions.
*Avoid: alert, AI check, price alert*

### **Check Breach**
A deterministic evaluation result showing a Decimal Check failed against newly verified World figures; it raises a candidate for human judgment rather than automatically marking a thesis broken.
*Avoid: sell signal, confirmed break*

### **Provenance Tier**
The verification class of a World Fact — either deterministic primary filing data (`primary_xbrl`) or primary issuer documentation extracted with a verbatim source locator (`primary_ir_extracted`); secondary commentary never qualifies.
*Avoid: confidence score, trust level*

### **Check State**
The deterministic outcome of evaluating a Decimal Check (`PASS`, `BREACH`, `STALE`, or `INCOMPLETE`, with `TAMPER_OR_UNAPPROVED` failing closed on integrity check), where missing, mismatched, or ambiguous inputs fail closed rather than passing.
*Avoid: boolean check, pass/fail*
