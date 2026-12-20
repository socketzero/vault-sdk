# EU Cyber Resilience Act (CRA)

**When:** now for the reporting process; the rest by 2027-12-11. **Who:** the owner (legal entity decisions),
the maintainer (process). **Cost:** internal effort; no notified-body fee expected for a default product.
This is the one regime that is **mandatory**, not optional, if Socket0 sells in the EU.

Dates (Travers Smith, <https://www.traverssmith.com/knowledge/knowledge-container/the-eu-cyber-resilience-acts-vulnerability-and-incident-reporting-requirements-are-now-live/>):
Article 14 reporting has applied since **2026-09-11**; full obligations and CE marking apply from **2027-12-11**.
Verify before relying on it: whether open-source *stewards* are covered by Art. 14 now or only from 2027-12-11 is disputed
(anwalt.de and Goodwin say 2027-12-11; Patchstack says now). If Socket0 monetises the SDK it is a **manufacturer**, not a steward,
so plan for now. Take legal advice.

## Steps

1. **Decide the role.** Socket0 sells the relay that uses this SDK, so treat it as a manufacturer.
2. **Classify.** The SDK alone is most likely a "default" product (self-assessment, Module A). The relay sits near the
   Class I identity-management and password-manager categories and needs a deliberate classification
   (<https://www.hsfkramer.com/notes/cybersecurity/2026-posts/cyber-resilience-act-commission-clarifies-important-and-critical-product-categories>).
3. **Reporting readiness (Art. 14).** Register for the ENISA Single Reporting Platform
   (factsheet: <https://www.enisa.europa.eu/sites/default/files/2026-07/ENISA_CRA_SRP_Factsheet_v1.0_0.pdf>), name a contact
   and a backup, and rehearse once with [security-fix-runbook](security-fix-runbook.md): **early warning within 24 hours,
   notification within 72 hours** of becoming aware of an actively exploited vulnerability.
4. **Technical file.** Keep: SBOM (PR2 produces it per release), vulnerability handling policy (SECURITY.md), risk assessment
   (the threat model), support period, update mechanism, user documentation.
5. **Before 2027-12-11:** declaration of conformity and CE marking (Module A for default products).

## Evidence to publish

SECURITY.md with the support period; SBOM and attestations on each release; a CRA page stating the manufacturer and contact.

## Do not claim

"CRA compliant" or "CE marked" before the declaration of conformity exists.
