# ANSSI CSPN (France, first-level security certification)

**When:** later, if a French or EU public-sector customer asks. **Who:** the owner, with a licensed lab (CESTI).
**Cost:** **quote-only**; no lab price list was found. Procedure caps lab work at 60 person-days
(ANSSI-CSPN-CER-P-01 v5.0: <https://cyber.gouv.fr/sites/default/files/document/ANSSI-CSPN-CER-P-01%20Certification_de_securite_de_premier_niveau_v5.0.pdf>).

CSPN is the only product scheme where a small library is a plausible target of evaluation: black-box tests in a bounded time and budget.
ANSSI sponsors some open-source evaluations (<https://cyber.gouv.fr/en/technological-and-cybersecurity-challenges/open-source/>),
which is the cheapest route.

## Steps

1. Read ANSSI's CSPN presentation and write a one-page security target: what the library does, its assumptions, the attacker.
2. Ask ANSSI about open-source sponsorship; in parallel ask two CESTI labs for quotes.
3. Freeze a version, prepare the spec and vectors ([spec-and-threat-model](spec-and-threat-model.md)); the lab works from them.
4. Run the evaluation, fix findings, obtain the certificate and the certification report.

## Evidence to publish

The ANSSI certificate and report.

## Do not claim

CSPN is **not** Common Criteria and **not** FIPS. Do not say "Common Criteria evaluated"; do not imply EUCC. Say "CSPN certified, version x".
