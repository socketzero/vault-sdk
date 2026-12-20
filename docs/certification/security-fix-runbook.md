# Security fix runbook

**When:** a vulnerability report arrives, or you find one. **Who:** the maintainer on duty (a person; every step has a clock).
**Cost:** $0. Disclosure and CVE steps use GitHub; EU reporting uses the ENISA platform.

```
report ─▶ private advisory ─▶ triage ─▶ fix in the advisory's private fork
                                        ├─ actively exploited? ──▶ CRA early warning ≤24h ─▶ notification ≤72h
                                        └─ no ───────────────────┐
                                                                  ▼
                  CVE (GitHub) ─▶ patch release ─▶ publish advisory ─▶ automated rungs re-run
```

## Steps

1. **Receive.** Reports arrive at <https://github.com/socketzero/vault-sdk/security/advisories/new>. Acknowledge promptly, within the target SECURITY.md states.
   Never ask for real keys or credentials; use synthetic ones.
2. **Triage.** Reproduce on the latest release. Set severity (CVSS) in the advisory. Note the affected and fixed versions.
   If a reporter went public already, treat it as actively exploited.
3. **Is it actively exploited?** (evidence of exploitation in the wild). If yes, start the EU clock now (below). The clock starts when you
   become aware.
4. **Fix privately.** In the advisory use **Start a temporary private fork**; push the fix and a test there. Do not open a public PR.
5. **Request a CVE.** In the advisory choose *Request CVE ID*; GitHub, as a CNA, assigns it, usually within a few days.
6. **Release.** Merge the private fork, let release-please cut the patch release (a `fix:` commit), confirm provenance on npm.
7. **Publish the advisory** with the CVE, the affected range and the fixed version; credit the reporter.
8. **Re-run.** The automated rungs re-run on the patch release (CodeQL, Scorecard, SBOM and attestation). If the fix touched a crypto path,
   the `crypto-relevant` label increments the audit-delta count.
9. **Post-mortem.** A short public note: cause, impact, what test now covers it.

## EU CRA reporting, only if actively exploited

Applies to Socket0 as a manufacturer (see [eu-cra](eu-cra.md); verify the steward question there). Report through the
ENISA Single Reporting Platform (<https://www.enisa.europa.eu/sites/default/files/2026-07/ENISA_CRA_SRP_Factsheet_v1.0_0.pdf>):

- **Early warning: within 24 hours** of awareness: that it is exploited, and the member states where known.
- **Notification: within 72 hours**: the vulnerability, affected product, corrective measures.
- **Final report**: deadline per the Act; check the current text. Verify before relying on it.

Keep a timestamped log (who became aware, when, what was sent). Rehearse once before you need it.

## Evidence to publish

The GitHub advisory with the CVE, the patched release, the post-mortem.

## Do not claim

"No known vulnerabilities". Say "no known unpatched vulnerabilities in the latest release", and only if true.
