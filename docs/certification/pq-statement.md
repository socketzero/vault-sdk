# Post-quantum readiness statement

**When:** now. **Who:** the maintainer. **Cost:** $0, about 1 hour.

## What is true

- The opt-in hybrid envelope is X-Wing: X25519 + ML-KEM-768 (FIPS 203), per `draft-connolly-cfrg-xwing-kem-11`
  (2026-09-23, expires 2027-03-27). The official Appendix C vectors run in CI.
- X-Wing is an **individual draft on the Independent Submission stream, "not endorsed by the IETF"**
  (<https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>). The format can change with the draft.
- NIST indicated the 2035 disallowance of quantum-vulnerable algorithms is not meant to hit approved PQ hybrids
  (<https://postquantum.com/security-pqc/nist-ir-8547-final/>); this supports the design.
- CNSA buyers would still need ML-KEM-1024; that point is general knowledge, **not verified** in the research.

## Steps

1. Add a "Post-quantum" README section using this wording: *"X-Wing per draft-connolly-cfrg-xwing-kem-11 using ML-KEM-768 (FIPS 203). The draft is not an IETF standard. Opt-in; the default envelope is X25519."*
2. On each draft revision, bump the vectors and the wording in one pull request.
3. Do not let anything write the hybrid format in production before the format ADR is accepted (README, "The catalog is the specification").

## Evidence to publish

The README section; the CI run of the Appendix C vectors.

## Do not claim

"NIST-approved", "CNSA 2.0 compliant", "quantum-safe", "IETF standard".
