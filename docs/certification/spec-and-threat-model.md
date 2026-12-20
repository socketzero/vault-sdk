# Published spec and threat model

**When:** this quarter, **before** buying an audit. **Who:** the maintainer (writes), outside cryptographers (review).
**Cost:** $0, about one week. It is also the main lever on audit price: scoping alone halved one
quote from $143k to $71k (OSTIF, <https://ostif.org/?p=3252>).

## Steps

1. Write one document in `docs/` (C2SP-style: short, normative, with test vectors inline) that fixes:
   the envelope (X25519 and X-Wing), the key group and bucket, the API key derivations, bundle v1 and v2,
   and the ten operations. The catalog under `solutions/socket0` is the source; the spec is its public, versioned extract.
2. Write the threat model beside it: assets (plaintext, K1, K2, API keys), attackers (a holder of another group's key,
   a revoked key holder, a storage reader, a network attacker), goals, and the explicit **out of scope** list
   (Web Crypto engines, the consuming application, endpoint compromise).
3. Publish the vectors as versioned JSON, including negative vectors: truncation, flipped AAD, wrong version byte, wrong key ID.
4. Ask for review: post to the CFRG mailing list or pqc-forum and open a GitHub Discussion. Say what you want checked.
5. Freeze: tag the version the audit will cover.

## Evidence to publish

The spec, the threat model, the vectors, the frozen tag, the review thread.

## Do not claim

"Peer reviewed" unless a named reviewer wrote something you can link. Do not describe the X-Wing
format as standardised: it is an individual draft (see [pq-statement](pq-statement.md)).
