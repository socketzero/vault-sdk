# SOC 2 and ISO 27001 (company level)

**When:** SOC 2 Type I this quarter if US healthcare buyers are in the pipeline; ISO 27001 if EU enterprises ask.
**Who:** the owner (contracts, budget); automation feeds a compliance platform. **These certify the company, not the library.**

## SOC 2 (US buyers)

Cost, vendor ranges, not quotes (<https://underdefense.com/blog/compliance-automation-pricing/>,
<https://soc2auditors.org/insights/soc-2-compliance-for-startups/>): platform about $6k–15k a year; auditor $5k–20k for Type I,
$8k–50k+ for Type II. Time: about 3 months to Type I, then a 3–6 month observation window for Type II.
Year one is roughly $11k–35k (platform plus Type I).

1. Pick a compliance platform and an auditor; get 2–3 quotes (EU-based auditors are acceptable to most US buyers; confirm with the buyer).
2. Connect GitHub to the platform: the ruleset, Dependabot, CodeQL, Scorecard and signed releases are the evidence.
3. Put the SDK's release pipeline (provenance, signed releases, branch rules) in the **system description** so the report covers it.
4. Type I, then Type II after the observation window.

## ISO 27001 (EU buyers)

Cost was **not researched**; verify before relying on it. Typically a certification body audit plus an ISMS;
Portugal has accredited bodies (check the IPAC list). Start only when an EU customer requires it.

## Evidence to publish

A trust page naming the auditor, the report type and the period. The report itself under NDA.

## Do not claim

"SOC 2 compliant" without the report; "SOC 2 certified" (it is an attestation, not a certificate); anything about the library itself.
