# OpenSSF Best Practices badge (and Socket.dev plan)

**When:** now. **Who:** a maintainer, on bestpractices.dev. **Cost:** $0, 3–6 hours.
Source: <https://www.bestpractices.dev/en>. It is self-certification: "mostly self-assertions".
Answer sheet: [best-practices-answers.md](best-practices-answers.md).

## Steps

1. Sign in to <https://www.bestpractices.dev/en> with GitHub, **Get Your Badge Now**, pick this repository.
2. Work the *passing* list (about 67 criteria; many pre-fill from the repo). Answers worth preparing:
   - `crypto_published`, `crypto_floss`: X25519, HKDF-SHA256, AES-256-GCM and ML-KEM-768 are published, open implementations; link `README.md`.
   - `crypto_call`: the SDK delegates to Web Crypto; link the source.
   - `crypto_keylength`, `crypto_working`, `crypto_random`: 256-bit keys, no MD4/MD5/DES/RC4, keys and nonces from the CSPRNG.
   - `crypto_pfs`: *Met* only if each envelope uses an ephemeral X25519 key. Check `src/envelope.ts` before answering.
   - `crypto_password_storage`: N/A (the SDK stores no passwords).
3. When passing is 100%, do **Baseline-1** on the same site (MUST-only list). Check each item against the repository; do not assume any is met automatically.
4. Put the project id in the README badge: replace the badge URL's id in `README.md`
   (`https://www.bestpractices.dev/projects/<id>/badge`). Until then the README links this guide instead of a badge.
5. Silver, gold and Baseline-2/3 need more than one maintainer. Do not attempt yet.

## Socket.dev open source plan

Free for OSI-licensed public projects: <https://socket.dev/blog/free-business-plan-upgrades-for-open-source>.
Email Socket (30 minutes), install the GitHub app on the repository. Verify before relying on it:
the exact eligibility terms were not read.

## Evidence to publish

The badge, linked from the README and the npm page.

## Do not claim

"Certified" or "audited". The badge is self-assessed; say "OpenSSF Best Practices: passing".
