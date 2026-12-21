# Post-quantum: X-Wing (opt-in)

Back to the [README](../README.md).

## Statement

Checked on 2026-12-21. This section says what the SDK claims about
post-quantum cryptography, and what it does not claim.

**The claim.** Use only this text:

> X-Wing per draft-connolly-cfrg-xwing-kem-11 with ML-KEM-768 (FIPS 203).
> The draft is not an IETF standard.
>
> It is opt-in. The default envelope is X25519.
>
> The hybrid protects confidentiality against a future quantum computer only
> for the envelopes that a caller seals with the hybrid.
>
> The SDK has no signatures. It makes no claim about post-quantum signatures.

**The facts and their sources:**

- ML-KEM-768 is the KEM of FIPS 203. NIST published the final text on
  2024-08-13.
- X-Wing combines X25519 and ML-KEM-768. The code uses draft revision 11,
  dated 2026-09-23, which expires on 2027-03-27. It is an individual draft of
  the Independent Submission stream. The page of the draft says that the IETF
  does not endorse it. The format can change with a new revision.
- The default envelope is X25519. The hybrid is opt-in, and the hybrid is
  not yet a stored format (README, "Status").
- The test vectors of Appendix C of draft revision 11 run in the test suite
  of CI. The test with the `noble` library runs on each runtime. The test with
  the native Web Crypto runs only where the runtime has it.
- The Web Crypto name of X-Wing is `MLKEM768-X25519`. A draft report of the
  WICG defines it. That report is not a W3C standard.

```text
FIPS 203:
https://csrc.nist.gov/pubs/fips/203/final
X-Wing draft, revision 11:
https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
Vectors:
https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt
Web Crypto modern algorithms:
https://wicg.github.io/webcrypto-modern-algos/
```

**What the claim does not cover:**

- An envelope that a caller seals with the default X25519 is not safe from a
  future quantum computer. An attacker who stores it today can open it later.
- The SDK does not sign anything. It has no post-quantum signature.
- A key of X25519 that was in use before is not safe. Never use it as a
  seed (see below).
- A runtime that has no X-Wing needs a `kem` from the caller. The code of the
  caller does the key encapsulation, and this statement does not cover it.

**Do not write** "NIST-approved", "CNSA 2.0 compliant", "quantum-safe" or
"IETF standard". Do not write the hybrid format in production before the
catalog ADR is accepted. If CNSA 2.0 matters to a buyer, ML-KEM-768 alone
is not enough for it. We did not verify the CNSA 2.0 parameter set against
a primary source.

On each new revision of the draft, change the vectors and this text in one
pull request. Background: [guide](certification/pq-statement.md).

A second envelope, `xwing-hkdf-aesgcm`, protects against a future quantum computer reading
what is stored today. **The default is still X25519, and no existing call changes.** X-Wing
([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/))
is X25519 and ML-KEM-768 combined, so it stays secure if either one holds.

    public    = 1216 raw bytes      private = 32-byte seed
    kem_ct    = 1120 bytes          shared secret = 32 bytes
    key       = HKDF-SHA256(ikm=ss, salt=kem_ct || group_pub, info="socket0/v2", 32)
    envelope  = "xwing-hkdf-aesgcm:" + b64(kem_ct || nonce(12) || ciphertext || tag(16))

The AAD is unchanged, as are bucket entries (60 bytes), key ids, API keys and `decoyUnwrap`.
One encapsulation is made per field, so an envelope is **1148 bytes** larger than its
plaintext (`HYBRID_ENVELOPE_OVERHEAD_BYTES`; `ENVELOPE_OVERHEAD_BYTES` stays 60).

**Opting in.** The recipient's public key names the algorithm, so `seal` needs no flag:

```ts
const pair = await generateGroup({ algorithm: HYBRID_SEAL_ALGORITHM }); // 1216-byte public half
const envelope = await seal(value, pair.publicKey, aad);                // xwing-hkdf-aesgcm
await open(envelope, pair.privateKey, aad);                             // the tag decides
```

`open` takes the algorithm the caller *expects*, as `{ algorithm }` or through a recipient
public half, and refuses a tag that differs with `EnvelopeFormatError`. That is the downgrade
refusal: a relay that knows its group is X-Wing (`group.algorithm()`) cannot be handed an
X25519 envelope. Bytes with no tag are read as X25519 unless told otherwise. `bootstrapKeyGroup`,
`removeKey` and `rotateGroup` take the same optional `algorithm` and `kem`. `sealRecovery` takes
them too, but there K1's `algorithm` is **required**.

**The KEM port.** `HybridKem` is `derivePublicKey(seed)`, `encapsulate(publicKey)` and
`decapsulate(seed, ciphertext)`. It is always an argument (`{ kem }`), never a global or a
setter. The default, `webCryptoHybridKem`, uses native `MLKEM768-X25519`: Node 24, and Workers
**with the `webcrypto_modern_algorithms` compatibility flag**. Node 22 and Safari have none;
there, or without the flag, the call throws `HybridKemUnavailableError` saying to pass `kem`,
and that error is never reported as a decryption failure. Lengths of everything a port returns
are checked. Anything a KEM throws on attacker-supplied bytes becomes the one
`VaultDecryptionError`.

**A group has one algorithm.** `rotateGroup` keeps the fields' algorithm and refuses mixed
fields and hybrid to X25519; X25519 to hybrid is the migration and uses a fresh seed. A group
with no fields has no algorithm to keep, so **rotating an empty group must name it**:
`rotateGroup(k1, [], keys, tenant, group, k0?, { algorithm })`, or it throws. A hybrid K1
sealed to an X25519 recovery key K0 is refused, because breaking K0 would reveal K1; an X25519
K1 under a hybrid K0 is allowed, and `removeKey` refuses an upgrade whose K0 is not hybrid
before sending anything.

**The library never guesses a private half's algorithm.** An X25519 key and an X-Wing seed are
both 32 bytes, so where nothing else says which one it holds, the call names it or throws:
`sealRecovery(k1, k0Public, groupId, { algorithm })` always, and `rotateGroup` for a group with
no fields. Both are a change from 0.6.0, where these calls took no algorithm. `removeKey` and
`bootstrapKeyGroup` read it from the group and need no change.

**Never reuse a private half or a phrase as a seed.** An X25519 private half, or an existing
24-word phrase, used as an X-Wing seed is revealed by whoever breaks the X25519 public half it
already has, which is the break this exists to survive. A seed is 32 fresh random bytes,
and `generateGroup` is the one path that makes it; `derivePublicKey` accepts any 32 bytes, so
never hand it one that already had a life as something else.

**Bundle version 2.** Version 1 cannot hold a 1216-byte public half. Version 2 keeps the 80-byte
group record and spends bytes 16 to 48 on `public_offset`, `public_length`, `algorithm`
(`1` X25519, `2` X-Wing) and 20 reserved zero bytes; the public half lives in `STRS`. The
writer takes `header.version`, and **version 1 output is byte-identical to 0.6.0**
(a golden bundle from the published package is in the tests). Version 1 writers refuse an
X-Wing group. The reader loads 1 and 2 and refuses, at load, an unknown algorithm code, a length
that does not fit its code, non-zero reserved bytes and a public half outside `STRS`; the half
is an immutable region, so a field cannot be pointed at it. A 0.6.0 reader refuses a version 2
bundle with `UnsupportedBundleVersionError`.

**Capacity cost.** The extra 1088 bytes per field come out of the 10 MiB bundle: with one
16-byte secret per connection, 1,000 connections are 1,390,400 bytes under X-Wing and 301,216
under X25519, and about 7,500 X-Wing connections fill a bundle. Size a shard for the algorithm
it holds.

**Migration order.** A writer ahead of a reader writes what nobody can read, so go from the
readers outward:

1. Accept the catalog ADR ([socketzero/solution#72](https://github.com/socketzero/solution/issues/72)).
2. Deploy readers (relays, shards, the API) that accept 1216-byte keys, `xwing-` envelopes and
   bundle version 2, and run on a runtime with X-Wing or pass a `kem`.
3. Only then move writers: publish version 2 bundles.
4. Rotate groups to X-Wing one at a time (`removeKey` with `algorithm`, or `rotateGroup`),
   giving a recovery key a hybrid K0 first. There is no way back to X25519 for a group.

Seeing and verifying it: `s0bundle inspect` names each group's algorithm, and `--open` reveals
X-Wing fields where the runtime can and says so where it cannot.
