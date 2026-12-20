# Scoped crypto-design and code review

**When:** first paid item, after the spec, vectors, frozen tag and out-of-scope list exist.
**Who:** the owner signs the contract; an engineer prepares the package. **Cost:** below.

## Price anchors (cash)

- EU boutique: Securitum €640–890 per day (<https://securitum.com/pricing.html>); 10–20 days = **€6.4k–17.8k** (10 × 640 = 6,400; 20 × 890 = 17,800).
- Trail of Bits-class: about $25k per engineer-week. **Secondary source only**, medium-low confidence; the primary document was not verified (<https://www.7blocklabs.com/blog/smart-contract-audit-cost-range-2026-and-trail-of-bits-smart-contract-audit-cost-benchmarks>). 1–4 weeks × $25k = $25k–100k.
- Oak Security: $44k per week for a 5-person team (<https://polkadot.subsquare.io/referenda/1520>).
- Least Authority: €62.9k after scoping down from about €110k (<https://www.dashcentral.org/p/DCG-Core-Audit>).
- Size reference: Trail of Bits reviewed noble-curves in 2 weeks (<https://trailofbits.com/library/noble-curves-library/>).
Most firms are quote-only; these are anchors, not offers.

## Steps

1. Package: frozen tag, spec, threat model, vectors, build instructions, out-of-scope list (Web Crypto engines, the consuming app).
2. Request quotes from 3 firms, at least one EU (Portugal / EU time zone first). Ask for a crypto-design review of the
   spec first and a code review second; they can be bought separately.
3. Agree: scope, version, report is public, disclosure window, re-test of fixes included.
4. Fix findings on a branch; the auditor re-tests; tag the audited version.
5. Publish the PDF in the repository and link it from the README and npm.

## Evidence to publish

Auditor, date, version audited, funder, PDF. Numbered history like noble's (<https://paulmillr.com/noble/>).

## Do not claim

"Audited" for later versions. Use the badge form **"audited v0.x + N crypto commits"**; the count comes from the
`crypto-relevant` label. Never "secure" or "no vulnerabilities".
