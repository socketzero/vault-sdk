# Certification and attestation

What we can prove about `@socket0/vault-sdk`, cheapest first, and how each proof is produced.
Rung numbers are the ranks in the research report (30 items, cheapest → most powerful).
Costs are cash, cited from that report; "quote-only" means no vendor publishes a price.
Status is as of 2026-12-21.

![The certification flow: per commit, per release, per security fix](flow.svg)

Rules this folder follows:

- **Automate first.** Anything a workflow can do, a workflow does. A human step exists only
  where a person has to decide, sign, pay or log in to someone else's site, and each such
  step has a guide here.
- **Claim only what is proven.** Each guide ends with what *not* to say. We never write
  "FIPS validated", "CNSA 2.0 compliant" or "Common Criteria evaluated".
- **EU first** (the owner is in Portugal), US second. Where a regime has both, the EU one
  is listed first.

## The four tracks

### 1. Free · automated (GitHub Actions)

| # | Rung | Proves | Cost | Automated by | Status |
|---|---|---|---|---|---|
| 1 | npm provenance (SLSA v1) | tarball built by this repo's workflow at a commit | $0 | `release-please.yml` | done (0.4.0 and later) |
| 3 | X-Wing draft-11 vectors | hybrid combiner is X-Wing, byte-exact | $0 | `ci.yml` | done |
| 4 | Golden envelope fixtures, tamper tests, Node/workerd interop | wire format pinned across runtimes | $0 | `ci.yml` | done: `vectors/vault-sdk-v1.json`, `vectors/vault-sdk-v2.json` |
| 6 | Branch ruleset on `main` | no force-push or deletion, required checks | $0 | `scripts/repo-settings.sh` + `settings-drift.yml` | done: ruleset applied 2026-12-21 |
| 7 | Dependabot + CodeQL | dependency and SAST hygiene | $0 | `dependabot.yml`, `codeql.yml` | done |
| 8 | OpenSSF Scorecard | public, machine-scored repo hygiene | $0 | `scorecard.yml` | done: 8.1 on 2026-12-21 |
| – | Crypto-path classification | which changes touch key material | $0 | `crypto-paths.yml`, `.github/crypto-paths.txt` | done |
| 12 | SBOM + signed release attestations | GitHub-side SLSA Build L2 | $0 | release evidence workflow | done (0.8.0 and later) |
| 14 | Wycheproof + CCTV vectors, all runtimes | platform primitives and SDK plumbing agree on edge cases | $0 | CI | done: `vectors/wycheproof`, `vectors/cctv` |
| 15 | fast-check property tests | composition invariants | $0 | CI | done: `src/properties.test.ts` |
| 16 | Reproducible-build check | tarball rebuildable from source | $0 | `verify-release.yml` | done |
| 17 | Differential test vs second implementation | independent implementation, same bytes | $0 | CI | later PR |
| 18 | SLSA Build L3 (reusable workflow) | build isolated from the caller | $0 | `build-and-attest.yml`, [document](slsa-build-l3.md) | from the next release, after `verify-release.yml` passes for it |

### 2. Free · human (a person clicks, writes or applies)

| # | Rung | Proves | Cost | Guide | Status |
|---|---|---|---|---|---|
| 2 | SECURITY.md + private reporting | a private disclosure path exists | $0 | [repo-settings](repo-settings.md) | done |
| 5 | npm 2FA-only, tokens disallowed | no token publish path | $0 | [npm-publishing-2fa](npm-publishing-2fa.md) | to do |
| 5 | GitHub immutable releases | tags and assets cannot be rewritten | $0 | [immutable-releases](immutable-releases.md) | **blocked**: PR #25 uploads assets after publish |
| 9 | Socket.dev OSS plan | third-party package-risk scoring | $0 | [best-practices-badge](best-practices-badge.md#socketdev-open-source-plan) | to do |
| 10 | Honest FIPS statement | what the SDK does and does not claim about FIPS 140-3 (no validation, no approved-mode claim) | $0 | [fips-statement](fips-statement.md) | done: [docs/fips.md](../fips.md) |
| 11 | PQ-readiness statement | precise, defensible PQ claim | $0 | [pq-statement](pq-statement.md) | done: [docs/post-quantum.md](../post-quantum.md#statement) |
| 13 | OpenSSF Best Practices (passing + Baseline-1) | self-certified against ~67 criteria | $0 | [best-practices-badge](best-practices-badge.md) | answers ready in [best-practices-answers](best-practices-answers.md). The owner registers. |
| 13a | Release GitHub App token | the release PR runs CI and CodeQL | $0 | [release-app-token](release-app-token.md) | to do |
| 19 | Spec + threat model + review request | open expert scrutiny; lever on audit price | $0 | [spec-and-threat-model](spec-and-threat-model.md) | to do |
| 20 | Verifpal → ProVerif model | symbolic secrecy and binding properties | $0 tools | [formal-model](formal-model.md) | to do |
| 21 | EU CRA manufacturer readiness | legal market access in the EU | internal effort | [eu-cra](eu-cra.md) | Art. 14 live since 2026-09-11 |
| 22 | Funded audit programs | free third-party audit, if accepted | $0 if accepted | [funded-audit-programs](funded-audit-programs.md) | apply opportunistically |
| – | Security-fix process | disclosure → CVE → patch, with CRA clocks | $0 | [security-fix-runbook](security-fix-runbook.md) | ready |

### 3. Paid · automated (a subscription, then workflows feed it)

| # | Rung | Proves | Cost | Guide | Status |
|---|---|---|---|---|---|
| 24 | SOC 2 Type I → II via a compliance platform | company controls operate as described | platform ~$6k–15k/yr (vendor ranges) | [iso-27001-and-soc2](iso-27001-and-soc2.md) | later; the platform pulls evidence from GitHub |
| 25 | Paid bug bounty platform | continuous incentivised testing | quote-only | [bug-bounty](bug-bounty.md) | low value until adoption |

### 4. Paid · human (a firm does the work)

| # | Rung | Proves | Cost | Guide | Status |
|---|---|---|---|---|---|
| 23 | Scoped crypto-design + code review, public report | independent experts found no critical flaw at version X | Securitum €640–890/day × 10–20 days = €6.4k–17.8k (cited rate); Trail of Bits ≈ $25k/eng-week, secondary source ([7blocklabs](https://www.7blocklabs.com/blog/smart-contract-audit-cost-range-2026-and-trail-of-bits-smart-contract-audit-cost-benchmarks)) | [crypto-audit](crypto-audit.md) | **first thing worth paying for** |
| 24 | SOC 2 auditor (Type I $5k–20k, II $8k–50k+, vendor ranges) | as above | see above | [iso-27001-and-soc2](iso-27001-and-soc2.md) | later |
| 27 | ANSSI CSPN (France, first-level certificate) | black-box evaluation, ≤60 lab person-days | quote-only | [anssi-cspn](anssi-cspn.md) | later, on customer demand |
| 28 | HITRUST e1 → i1 | healthcare-grade control assurance | e1 ~$35k–50k, i1 ~$40k–80k (estimates) | [hitrust](hitrust.md) | later, when a health system asks |
| 26 | Commercial formal verification | mechanised proof of the protocol | quote-only | [formal-model](formal-model.md#commercial-proof) | later |
| 29 | Common Criteria / EUCC / NIAP | evaluated against a protection profile | quote-only | not realistic for a library | – |
| 30 | Own FIPS 140-3 module | NIST-validated module | $16k + $3k NIST fee (L1) + lab quote | [fips-statement](fips-statement.md#why-not-a-fips-140-3-certificate) | not realistic |

ISO 27001 is covered in [iso-27001-and-soc2](iso-27001-and-soc2.md); its cost was not researched.

## Order of work

1. **Now, free, about a week:** run `scripts/repo-settings.sh apply` ([repo-settings](repo-settings.md)),
   npm 2FA-only, Best Practices badge, FIPS and PQ statements.
2. **This quarter, low cost:** spec and threat model, Verifpal model, property and differential tests,
   SLSA L3, CRA process, SOC 2 Type I kick-off, grant applications.
3. **Later, paid:** the scoped crypto review (spec and frozen scope first, because scoping alone has halved quotes),
   SOC 2 Type II, HITRUST on demand.

## When code changes

[flow.svg](flow.svg) is the picture. In words:

- every pull request is labelled `crypto-relevant` or `hygiene-only` from `.github/crypto-paths.txt` (fail closed: all of `src/`, `bin/` and the build inputs count, minus an explicit allow-list);
- every release gets provenance, an SBOM with attestation and a Scorecard run;
- a security fix follows [security-fix-runbook](security-fix-runbook.md); the automated rungs re-run on the patch release;
- the audit badge says "audited v0.x + N crypto commits". When N passes the threshold the delta-review
  rung and a funding goal open (the funding mechanism is a separate workstream).

## Files

- Workflows: `.github/workflows/codeql.yml`, `scorecard.yml`,
  `crypto-paths.yml`, `settings-drift.yml`, `release-please.yml`,
  `build-and-attest.yml`, `verify-release.yml`
- Config: `.github/dependabot.yml`, `.github/crypto-paths.txt`
- Scripts: `scripts/repo-settings.sh` (`apply` / `verify`), `scripts/classify-paths.sh`
- Source of the numbers: the research report "Vault SDK certification and attestation" (2026-12-20).
  Anything it did not verify is marked **verify before relying on it** in the guides.
