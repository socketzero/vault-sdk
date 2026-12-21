# OpenSSF Best Practices badge: answer sheet for the `passing` level

This sheet holds one answer for each of the 67 criteria of the `passing`
level. A maintainer copies each answer into
<https://www.bestpractices.dev/en> in a short time. **Nothing is submitted
yet.** No one signed in, and no form was changed. The steps are in
[best-practices-badge.md](best-practices-badge.md).

## Source of the criteria

- List: `criteria/criteria.yml` in
  <https://github.com/coreinfrastructure/best-practices-badge>, at commit
  `880f1cb943a815f4418980391360d47e707321fa` (2026-06-25).
- Text of each criterion: `config/locales/en.yml` in the same repository.
- Live list: <https://www.bestpractices.dev/en/criteria/0>.
- Checked against this repository on 2026-12-21, at release v0.8.0.

## How to use the sheet

- Each justification is in backticks, ready to paste. It uses plain English,
  and stelint does not read it.
- `N/A` is a valid answer only where the criterion allows it.
- A justification that starts with OWNER MUST ATTEST is a claim about a
  person. Only a maintainer can make it.
- The site can pre-fill some answers. Compare each one with this sheet.

## Result

Met 57, Unmet 4, N/A 6. Total 67. The badge needs each MUST criterion to be
Met or N/A. Three Unmet items block the badge or need a justification:
`interact` (MUST), `static_analysis_fixed` (MUST) and
`contribution_requirements` (SHOULD). The fourth, `tests_documented_added`,
is SUGGESTED.

## Basics

| ID | Answer | Justification (paste) |
|---|---|---|
| `description_good` | Met | `Repository README, first paragraph: Vault SDK is the one implementation of the Socket0 vault (envelope, key group, API key format, binary bundle). https://github.com/socketzero/vault-sdk/blob/main/README.md` |
| `interact` | Unmet | `README says how to obtain (npm install) but has no section on feedback or contribution. Add CONTRIBUTING.md and a README link. https://github.com/socketzero/vault-sdk/blob/main/README.md` |
| `contribution` | Met | `Hosted on GitHub: issues and pull requests are the process (https://github.com/socketzero/vault-sdk/issues, https://github.com/socketzero/vault-sdk/pulls). Stronger once CONTRIBUTING.md exists.` |
| `contribution_requirements` | Unmet | `No CONTRIBUTING.md. Requirements exist in docs/development.md (npm run check, 100% coverage, no any or ts-ignore) but are not linked as contribution rules. Add CONTRIBUTING.md.` |
| `floss_license` | Met | `MIT license. https://github.com/socketzero/vault-sdk/blob/main/LICENSE` |
| `floss_license_osi` | Met | `MIT is OSI-approved. https://github.com/socketzero/vault-sdk/blob/main/LICENSE` |
| `license_location` | Met | `Top-level LICENSE file. https://github.com/socketzero/vault-sdk/blob/main/LICENSE` |
| `documentation_basics` | Met | `README covers install, use (code sample), invariants and secure use (seal needs no secret; opening needs an API key). https://github.com/socketzero/vault-sdk/blob/main/README.md and https://github.com/socketzero/vault-sdk/blob/main/docs/invariants.md` |
| `documentation_interface` | Met | `README table of the ten operations, docs/surface.md, and TSDoc in the shipped dist/*.d.ts. https://github.com/socketzero/vault-sdk/blob/main/docs/surface.md` |
| `sites_https` | Met | `Repository https://github.com/socketzero/vault-sdk, npm https://www.npmjs.com/package/@socket0/vault-sdk and homepage https://vault.socket0.com all use HTTPS (http redirects with 301).` |
| `discussion` | Met | `GitHub issues and pull requests: searchable, URL-addressable, open to new people, no client install. https://github.com/socketzero/vault-sdk/issues` |
| `english` | Met | `All documentation, issues and code comments are in English.` |
| `maintained` | Met | `Commits on 2026-12-21; releases v0.8.0 (2026-12-20) and v0.7.0 (2026-12-17); open Dependabot PRs. https://github.com/socketzero/vault-sdk/releases` |

## Change control

| ID | Answer | Justification (paste) |
|---|---|---|
| `repo_public` | Met | `Public git repository. https://github.com/socketzero/vault-sdk` |
| `repo_track` | Met | `Git history records author, date and change. https://github.com/socketzero/vault-sdk/commits/main` |
| `repo_interim` | Met | `Every change lands on main through a pull request between releases, not only at release time. https://github.com/socketzero/vault-sdk/pulls?q=is%3Apr` |
| `repo_distributed` | Met | `Git.` |
| `version_unique` | Met | `Each release has a unique version (0.2.0 to 0.8.0) in package.json and on npm. https://github.com/socketzero/vault-sdk/releases` |
| `version_semver` | Met | `Semantic Versioning, enforced by release-please (conventional commits). https://github.com/socketzero/vault-sdk/blob/main/release-please-config.json` |
| `version_tags` | Met | `Each release has a git tag (v0.4.0 to v0.8.0) and a GitHub release. https://github.com/socketzero/vault-sdk/tags` |
| `release_notes` | Met | `CHANGELOG.md, grouped by Features, Bug Fixes and BREAKING CHANGES, repeated in each GitHub release body. Written by release-please from conventional commit titles, so the maintainer must keep titles human-readable. https://github.com/socketzero/vault-sdk/blob/main/CHANGELOG.md` |
| `release_notes_vulns` | N/A | `No CVE has been assigned to a vulnerability in this package and no GitHub security advisory is published (https://github.com/socketzero/vault-sdk/security/advisories). Re-answer if one is ever fixed.` |

## Reporting

| ID | Answer | Justification (paste) |
|---|---|---|
| `report_process` | Met | `GitHub issues are enabled. SECURITY.md covers vulnerabilities. https://github.com/socketzero/vault-sdk/issues` |
| `report_tracker` | Met | `GitHub issue tracker. https://github.com/socketzero/vault-sdk/issues` |
| `report_responses` | Met | `No bug report from an outside user has been received, so none is unanswered. https://github.com/socketzero/vault-sdk/issues?q=is%3Aissue` |
| `enhancement_responses` | Met | `No enhancement request from an outside user has been received, so none is unanswered. https://github.com/socketzero/vault-sdk/issues?q=is%3Aissue` |
| `report_archive` | Met | `GitHub issues are public and searchable. https://github.com/socketzero/vault-sdk/issues?q=is%3Aissue` |
| `vulnerability_report_process` | Met | `SECURITY.md, section Reporting a vulnerability. https://github.com/socketzero/vault-sdk/blob/main/SECURITY.md` |
| `vulnerability_report_private` | Met | `SECURITY.md points to GitHub private vulnerability reporting (enabled, checked with the API). https://github.com/socketzero/vault-sdk/security/advisories/new` |
| `vulnerability_report_response` | N/A | `No vulnerability report was received in the last 6 months. The owner must confirm this against private advisories, which an API token without admin rights cannot list.` |

## Quality

| ID | Answer | Justification (paste) |
|---|---|---|
| `build` | Met | `npm run build (tsc) rebuilds dist/ from src/. CI builds on every pull request and the release workflow builds from the tag. https://github.com/socketzero/vault-sdk/blob/main/docs/development.md` |
| `build_common_tools` | Met | `npm scripts and the TypeScript compiler. https://github.com/socketzero/vault-sdk/blob/main/package.json` |
| `build_floss_tools` | Met | `Node.js, npm, TypeScript and Biome, all FLOSS.` |
| `test` | Met | `Vitest suite in src/**/*.test.ts (MIT, public), run with npm test; documented in docs/development.md. https://github.com/socketzero/vault-sdk/blob/main/docs/development.md` |
| `test_invocation` | Met | `npm test (vitest run), the standard way for a Node package.` |
| `test_most` | Met | `Coverage thresholds of 100% for lines, functions, branches and statements, enforced by npm run check. https://github.com/socketzero/vault-sdk/blob/main/vitest.config.ts` |
| `test_continuous_integration` | Met | `CI runs the suite on Node 22 and 24 on every pull request and push to main. https://github.com/socketzero/vault-sdk/blob/main/.github/workflows/ci.yml` |
| `test_policy` | Met | `The CI gate fails below 100% coverage, so new functionality needs tests before it can merge. https://github.com/socketzero/vault-sdk/blob/main/docs/development.md. Better with a written sentence in CONTRIBUTING.md.` |
| `tests_are_added` | Met | `Recent major changes carry tests: https://github.com/socketzero/vault-sdk/pull/34 (src/envelope.test.ts, src/upstream-vectors.test.ts) and https://github.com/socketzero/vault-sdk/pull/32 (reader, writer and layout tests).` |
| `tests_documented_added` | Unmet | `No change-proposal instructions (no CONTRIBUTING.md, no pull request template) state that tests are required. Add them.` |
| `warnings` | Met | `TypeScript strict mode with extra flags (noUncheckedIndexedAccess, exactOptionalPropertyTypes, noUnusedLocals) and Biome recommended rules. https://github.com/socketzero/vault-sdk/blob/main/tsconfig.json and https://github.com/socketzero/vault-sdk/blob/main/biome.json` |
| `warnings_fixed` | Met | `npm run check (typecheck and Biome) must pass in CI; there are no suppressions: any, ts-ignore and coverage-ignore comments are not allowed (docs/development.md).` |
| `warnings_strict` | Met | `The strictest practical compiler options and noExplicitAny and noNonNullAssertion set to error. https://github.com/socketzero/vault-sdk/blob/main/tsconfig.json` |

## Security

| ID | Answer | Justification (paste) |
|---|---|---|
| `know_secure_design` | Met | `OWNER MUST ATTEST. Evidence: docs/invariants.md applies least privilege (seal needs no secret), fail-safe defaults, complete mediation and no third-party code (zero dependencies). https://github.com/socketzero/vault-sdk/blob/main/docs/invariants.md` |
| `know_common_errors` | Met | `OWNER MUST ATTEST. Evidence: docs/invariants.md records and counters ambiguous concatenation (length-prefixed AAD), low-order X25519 points, nonce reuse, unauthenticated checksums and oracle leaks (decoy unwrap). https://github.com/socketzero/vault-sdk/blob/main/docs/invariants.md` |
| `crypto_published` | Met | `X25519 (RFC 7748), HKDF-SHA256 (RFC 5869), AES-256-GCM (NIST SP 800-38D). Opt-in X-Wing (X25519 with ML-KEM-768, FIPS 203, IETF draft). https://github.com/socketzero/vault-sdk/blob/main/docs/invariants.md` |
| `crypto_call` | Met | `Every primitive is a Web Crypto call (globalThis.crypto.subtle); no primitive is re-implemented. https://github.com/socketzero/vault-sdk/blob/main/src/envelope.ts` |
| `crypto_floss` | Met | `Web Crypto is implemented in FLOSS runtimes (Node.js, workerd, browsers) and every algorithm is an open standard.` |
| `crypto_keylength` | Met | `AES-256 keys (256-bit symmetric), X25519 (about 128-bit security, 255-bit curve), SHA-256 and 256-bit API keys. No smaller key size exists in the code, so none can be enabled. https://github.com/socketzero/vault-sdk/blob/main/src/envelope.ts` |
| `crypto_working` | Met | `Only AES-256-GCM (authenticated), X25519, HKDF-SHA256, HMAC-SHA256 and SHA-256. No MD4, MD5, DES, RC4, ECB or CBC. CRC-32 in the API key display form is a typo check, not a security mechanism. https://github.com/socketzero/vault-sdk/blob/main/docs/invariants.md` |
| `crypto_weaknesses` | Met | `No SHA-1, no CBC and no unauthenticated mode. The bundle checksum (truncated SHA-256) is documented as corruption detection, not tamper protection (SECURITY.md).` |
| `crypto_pfs` | N/A | `Recommended N/A, not Met. The SDK is not an interactive key agreement protocol: seal makes a fresh ephemeral X25519 key per envelope (src/envelope.ts, seal), but the recipient key is long-term and must open stored data later, so an envelope is not forward secret against that key. Say so in the justification. https://github.com/socketzero/vault-sdk/blob/main/src/envelope.ts` |
| `crypto_password_storage` | N/A | `The SDK stores no passwords and authenticates no external users.` |
| `crypto_random` | Met | `All keys, ephemeral keys and nonces come from crypto.getRandomValues (src/envelope.ts randomBytes, src/api-key.ts generateApiKey, src/group.ts wrap nonce). No Math.random in src/. https://github.com/socketzero/vault-sdk/blob/main/src/envelope.ts` |
| `delivery_mitm` | Met | `Delivered over HTTPS from npm and GitHub, with npm registry signatures and a SLSA provenance attestation, plus GitHub release attestations and SBOMs. https://github.com/socketzero/vault-sdk/blob/main/.github/workflows/release-please.yml` |
| `delivery_unsigned` | Met | `No hash is fetched over http; the repository has no http:// download URL.` |
| `vulnerabilities_fixed_60_days` | Met | `No known vulnerability of medium or higher severity: no advisory, no Dependabot alert open. Caution: CodeQL alert 10 (js/polynomial-redos, src/registrar-http.ts, high) opened 2026-12-20; triage before 2027-02-18. https://github.com/socketzero/vault-sdk/security/code-scanning` |
| `vulnerabilities_critical_fixed` | Met | `No critical vulnerability has been reported.` |
| `no_leaked_credentials` | Met | `GitHub secret scanning and push protection are enabled. Keys in tests and docs are synthetic. Owner: run a full-history scan once (for example gitleaks) before answering.` |

## Analysis

| ID | Answer | Justification (paste) |
|---|---|---|
| `static_analysis` | Met | `CodeQL (security-extended) runs on every pull request, every push to main and weekly. https://github.com/socketzero/vault-sdk/blob/main/.github/workflows/codeql.yml` |
| `static_analysis_common_vulnerabilities` | Met | `The CodeQL security-extended suite looks for common vulnerabilities (CWE classes).` |
| `static_analysis_fixed` | Unmet | `Six CodeQL alerts of medium or high severity are open (numbers 10, 11, 13, 14, 15 and 16, opened 2026-12-20) and are not yet triaged. Fix or dismiss each with a reason, then answer Met. https://github.com/socketzero/vault-sdk/security/code-scanning` |
| `static_analysis_often` | Met | `CodeQL runs on every commit to a pull request and main.` |
| `dynamic_analysis` | Met | `The criterion accepts an automated test suite with at least 80% branch coverage; this suite has 100%, plus fast-check property tests and Wycheproof vectors. https://github.com/socketzero/vault-sdk/blob/main/vitest.config.ts and https://github.com/socketzero/vault-sdk/blob/main/src/properties.test.ts` |
| `dynamic_analysis_unsafe` | N/A | `TypeScript on a memory-safe runtime; no C or C++.` |
| `dynamic_analysis_enable_assertions` | Met | `Tests and property tests run with every assertion and runtime check active; the library never strips its checks (no production-only mode).` |
| `dynamic_analysis_fixed` | N/A | `No vulnerability has been found by dynamic analysis.` |

## Unmet: what to add before submitting

1. `interact` (MUST): add `CONTRIBUTING.md`. Link it from the README. The
   file tells how to report a bug (GitHub issues). It tells how to send a
   change (pull request). It links SECURITY.md for a vulnerability.
2. `static_analysis_fixed` (MUST): triage CodeQL alerts 10, 11, 13, 14, 15
   and 16. Fix each one. Or dismiss it with a reason. Alert 10 is in shipped
   code (`src/registrar-http.ts`, line 96). The others are in `scripts/` and
   `interop/`.
3. `contribution_requirements` (SHOULD): put the rules in `CONTRIBUTING.md`:
   `npm run check`, 100% coverage, no `any` or `@ts-ignore`, Conventional
   Commits and `stelint`.
4. `tests_documented_added` (SUGGESTED): in `CONTRIBUTING.md` and in a pull
   request template, state that new functionality needs tests.

## Small repo changes that turn Unmet into Met

None of these is in this pull request.

- Add `CONTRIBUTING.md` (fixes items 1, 3 and 4), one README line that links
  it, and `.github/pull_request_template.md` with a "tests added" box.
- Triage the six CodeQL alerts (fixes item 2). This also lifts the Scorecard
  SAST result.
- Run a scan of the full history for secrets one time, to support
  `no_leaked_credentials`.
- Check the private security advisories, to support
  `vulnerability_report_response` and `release_notes_vulns`.

## Two answers that need a decision

- `crypto_pfs`: [best-practices-badge.md](best-practices-badge.md) says Met if
  each envelope uses an ephemeral X25519 key. `seal` does make a new
  ephemeral key for each envelope (`src/envelope.ts`). But the recipient key
  is long-term, and its owner must open old envelopes. Thus an envelope is
  not forward secret against that key. This sheet answers N/A. The answer
  Met is wrong.
- `know_secure_design` and `know_common_errors`: a maintainer must attest.
  The support is `docs/invariants.md`.
