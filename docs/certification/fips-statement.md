# Honest FIPS statement

**When:** now. **Who:** the maintainer writes, anyone technical reviews. **Cost:** $0, about 2 hours.

## What is true (research, 2026-12-20)

- The SDK has **no primitives of its own**; it calls Web Crypto. On Node with an OpenSSL FIPS provider, AES-GCM and HKDF run
  inside a validated module (example: CMVP #4985; <https://openssl-library.org/post/2025-03-11-fips-140-3>).
- The default X25519 key agreement is **not** an approved algorithm: the FIPS 140-3 Implementation Guidance disallows it (IG C.K, <https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf>), and NIST's 2025 proposal
  declined to approve it (<https://www.nist.gov/news-events/news/2025/07/nist-proposes-update-sp-800-56a-and-revise-sp-800-56c>).
  The OpenSSL FIPS provider's security policy lists X25519 as non-approved-but-allowed only inside the X25519MLKEM768 hybrid (cert 5586, <https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf>); whether that covers X-Wing needs a lab's answer.
- Cloudflare Workers cannot enable FIPS mode (<https://developers.cloudflare.com/workers/runtime-apis/nodejs/crypto>).

## Steps

1. Add a "FIPS" section to the README with exactly this scope: *"On Node.js started with an OpenSSL FIPS provider, the AES-256-GCM
   and HKDF-SHA256 operations run in a FIPS 140-3 validated module. The default X25519 and X-Wing key agreement are not approved
   algorithms. This SDK is not itself FIPS validated."*
2. Name the validated module and certificate number you tested with, and the date. Verify before relying on it: re-check the CMVP entry.
3. Product decision, before the audit is scoped: whether to add an opt-in approved suite (P-256/P-384 or ML-KEM-only). It decides whether regulated buyers can ever accept the SDK.

## Why not a FIPS 140-3 certificate

It validates a *module*; the SDK has none inside a boundary. NIST fees alone are $16k + $3k (Level 1, 2026;
<https://csrc.nist.gov/projects/cryptographic-module-validation-program/nist-cost-recovery-fees>), plus a lab quote, plus a
queue of 285 modules in active review as of July 2026 (<https://help.fedramp.gov/hc/en-us/articles/53386638354843-Q-Will-FedRAMP-provide-guidance-on-the-sunsetting-of-FIPS-140-2-What-do-I-do-if-our-planned-140-3-Module-is-not-yet-approved>), and a 1–2+ year timeline (an estimate; verify before relying on it). Not realistic.

## Evidence to publish

The README section and a test run on a FIPS-enabled Node.

## Do not claim

"FIPS validated", "FIPS compliant", "FIPS approved". Never imply the library holds a certificate.
