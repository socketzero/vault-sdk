# Formal model of the envelope and key wrap

**When:** this quarter, after the spec. **Who:** the maintainer (Verifpal), a specialist (ProVerif/Tamarin).
**Cost:** tools $0; Verifpal 2–5 days, ProVerif 1–3 weeks (estimates).
Sources: Verifpal 1.0 <https://symbolic.software/blog/2026-08-15-verifpal-1-0/>; Trail of Bits handbook
<https://trailofbits.github.io/testing-handbook-preview/pr-preview/pr-12/docs/formal-verification> (start with Verifpal).

## Steps

1. Install Verifpal. Model the envelope and the K2 → K1 → plaintext ladder.
2. State the properties: secrecy of plaintext and K1 against an attacker holding other API keys and revoked keys;
   AAD binds the bundle header; key-ID binding (no key substitution); a revoked key cannot open a re-wrapped field.
3. Commit the `.vp` file and CI output next to the spec. Re-run on every spec change.
4. If a property is subtle, port to ProVerif.
5. Tie it to the code: the differential tests (later PR) check the TypeScript against the spec the model came from.

## Commercial proof

Cryspen (<https://cryspen.com/prove/>) and Trail of Bits do mechanised analysis; quote-only. hax targets Rust,
so it does not apply to this TypeScript code. Computational proof of the X-Wing combiner is overkill: it has its own analysis.

## Evidence to publish

The model file, the property list, the tool version, the run log.

## Do not claim

"Formally verified". Say "symbolic model of the protocol in Verifpal; the implementation is tested against it, not proved".
