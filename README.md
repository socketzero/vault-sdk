# @socket0/vault-sdk

[![npm](https://img.shields.io/npm/v/%40socket0%2Fvault-sdk?color=4A56C0&label=npm)](https://www.npmjs.com/package/@socket0/vault-sdk)
[![license](https://img.shields.io/npm/l/%40socket0%2Fvault-sdk?color=4A56C0)](./LICENSE)
[![node](https://img.shields.io/node/v/%40socket0%2Fvault-sdk?color=4A56C0)](#toolchain)
[![types](https://img.shields.io/npm/types/%40socket0%2Fvault-sdk?color=4A56C0)](#the-surface)
[![dependencies](https://img.shields.io/badge/dependencies-0-4A56C0)](#no-dependencies)
[![coverage](https://img.shields.io/badge/coverage-100%25-4A56C0)](#toolchain)
[![module](https://img.shields.io/badge/module-ESM_only-4A56C0)](#toolchain)
[![crypto](https://img.shields.io/badge/crypto-Web_Crypto_only-4A56C0)](#invariants)
[![unpacked size](https://img.shields.io/npm/unpacked-size/%40socket0%2Fvault-sdk?color=4A56C0&label=unpacked)](https://www.npmjs.com/package/@socket0/vault-sdk?activeTab=code)
[![Vault Playground](https://img.shields.io/badge/Vault_Playground-vault.socket0.com-4A56C0)](https://vault.socket0.com)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/socketzero/vault-sdk/badge)](https://scorecard.dev/viewer/?uri=github.com/socketzero/vault-sdk)
[![CodeQL](https://github.com/socketzero/vault-sdk/actions/workflows/codeql.yml/badge.svg)](https://github.com/socketzero/vault-sdk/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://img.shields.io/badge/OpenSSF_Best_Practices-in_progress-4A56C0)](docs/certification/best-practices-badge.md)

Vault SDK is the one implementation of the Socket0 vault: the envelope, the key group and its bucket,
the API key format, and the binary bundle. No I/O, no globals, no ambient config — every
input is an argument, which is what makes one build safe at the edge, in the control plane
and on a laptop.

Three parties call it and must agree byte for byte: the control plane seals a field with a
group's public half, the relay unwraps that group's private half with a presented API key
and opens the field, and a tenant's own code generates a group, wraps it under a new API key
and seals a credential before it is ever transmitted. A disagreement between any two of them
is a credential one party wrote and another cannot read — discovered weeks later, on
somebody's first relayed call, with the plaintext long gone.

- **npm** — <https://www.npmjs.com/package/@socket0/vault-sdk>
- **Source** — <https://github.com/socketzero/vault-sdk>
- **Vault Playground** — <https://vault.socket0.com> ([source](https://github.com/socketzero/vault-playground))
- **Video** — <https://youtu.be/3Z7Mkl24-x4> (71 seconds)

[![Vault SDK in 71 seconds: seal secrets so your own server can't read them](https://img.youtube.com/vi/3Z7Mkl24-x4/maxresdefault.jpg)](https://youtu.be/3Z7Mkl24-x4)

## Try it before you depend on it

**[vault.socket0.com](https://vault.socket0.com)** runs this package in the browser — not a
mock of it. Web Crypto mints real X25519 groups and real API keys in the tab, `writeBundle`
emits the bytes on the right, and `readBundle` reads them back. Nothing is uploaded.

[![Vault Playground: a vault on the left, its binary bundle on the right](https://vault.socket0.com/shots/playground.png)](https://vault.socket0.com)

Build a vault on the left and the bundle appears on the right with its size, its checksum
and its decoded section table; paste a bundle instead and it projects back onto the form.
Present the API key and it will unwrap the group and open the fields, which is the whole
asymmetry this package exists to enforce — sealing needs a public half, opening needs a key
somebody holds.

Its **How it works** panel is the short version of the invariants below:

[![The how-it-works panel, showing the K2 to K1 to plaintext key ladder](https://vault.socket0.com/shots/playground-help.png)](https://vault.socket0.com)

## The catalog is the specification

This repository implements a specification it does not own. The authority is the
metaframework catalog under `solutions/socket0`:

| Document | What it fixes |
|---|---|
| `product/vault-sdk/index.md` | why this package exists and what it owns |
| `product/vault-sdk/component/sealing/index.md` | the operations and the asymmetry in them |
| `datamodel/api-key/index.md` | the key format and the two derivations |
| `datamodel/sealed-secret/construction.md` | the envelope, exactly |
| `product/vault-sdk/datamodel/bundle/index.md` | the binary layout, the index, the write-back cache |
| `product/vault-sdk/datamodel/bundle/schema.json` | what that layout encodes, logically |
| `protocol/vault-operations/` | the ten operations that are the contract |
| `.../tenant/datamodel/key-group/index.md` | what a key group is and bounds |

When the code and the catalog disagree, the catalog is right and the code is a defect.
Change the catalog first.

**The catalog does not yet describe the X-Wing envelope or bundle version 2.** Both are
implemented here ahead of it, as an opt-in; the ADR that adds them is tracked in
[socketzero/solution#72](https://github.com/socketzero/solution/issues/72). **Nothing should
write the hybrid format in production before that ADR is accepted**: a stored envelope or
bundle is read for years, and this is the one format that cannot be quietly changed after the
fact. Until then the X25519 envelope and bundle version 3 (version 1's layout with a checksum
that covers the header) are the format.

## The surface

`protocol/vault-operations` names **ten** operations, and `transport.yaml` lists the same
ten and nothing else. They are exported from `src/index.ts` under exactly those names:

| Operation | Needs a secret |
|---|---|
| `generateGroup(options?)` | no |
| `seal(value, groupPublicKey, aad, options?)` | **no** |
| `open(envelope, k1Private, aad, publicKeyOrOptions?)` | yes — K1 private |
| `wrap(k1Private, apiKey, tenantId, groupId)` | yes — an API key |
| `unwrap(entry, apiKey, tenantId, groupId)` | yes — an API key |
| `deriveKeyId(apiKey, tenantId)` | yes — an API key |
| `parseKey(display)` | no |
| `rotateGroup(oldPriv, fields, apiKeys, tenantId, groupId, recoveryPub?, options?)` | yes — an API key |
| `writeBundle(input)` | no |
| `readBundle(buffer)` | no |

**That table is the contract**, and every added parameter is optional and defaults to
X25519: a caller written against the three-argument forms behaves exactly as before. The
package exports more than it — encoders, parsers,
layout constants, branded-type constructors, the error taxonomy — and everything past the
`IMPLEMENTATION` divider in `src/index.ts` is exactly that: reachable by a consumer, not
contract. It may change without the protocol version changing, and no other component may
depend on it.

**Rotation is one operation, not a recipe.** `rotateGroup` returns the new public half, the
resealed fields and the rebuilt bucket **together or not at all**, because a partial write
leaves fields no surviving key can open and there is no recovery path. It writes nothing;
persisting the whole result atomically is the caller's job, and the caller is the only party
that can.

**A group may have a recovery key, K0** (`adr/0035`). Its private half is what a 24-word
phrase encodes; the phrase code itself lives with the interface that shows it, not here.
Given K0's public half, `rotateGroup` also returns `recovery`: the new K1 sealed to K0
(`sealRecovery`), bound by `recoveryAssociatedData(groupId, k1Public)` to this group and this
generation. `openRecovery(entry, k0Private, groupId, k1Public)` gives K1 back. Sealing needs
only K0's public half, so a rotation never needs the phrase. The argument is optional: a
caller rotating a group that has a K0 must pass it and persist `recovery` with the rest of
the generation, or the phrase stops recovering the group. The library cannot tell. A recovery
key is not a key in the bucket and never satisfies `buildBucket`'s minimum.

## Invariants

These are not preferences. Each of them fails silently if broken.

**There are two envelopes, and the default is `x25519-hkdf-aesgcm`.** Payload is
`eph_pub(32) || nonce(12) || ciphertext || tag(16)`, serialised as `"<alg>:<base64>"`.
The content key is `HKDF-SHA256(ikm=X25519(eph.priv, group_pub), salt=eph.pub || group_pub,
info="socket0/v1", 32)`. The other, `xwing-hkdf-aesgcm`, is opt-in and described
[below](#post-quantum-x-wing-opt-in). The tag in front of the payload names the algorithm; a
reader never guesses it from the length. An all-zero X25519 shared secret (a low-order point,
RFC 7748 section 6.1) is refused by the SDK's own constant-time check, not only by the runtime.
Either way, whether the runtime throws or returns the zero bytes, `open` throws
`VaultDecryptionError` and `seal` throws `VaultError`; no raw `DOMException` escapes.

**Sealing needs no secret.** `seal()` takes a public key. There is no code path in this
package that seals with a private half, and a reviewer confirms that property by reading
the signature rather than the implementation.

**The associated data binds identity, and it is length-prefixed.**

    AAD(a, b, ...) = u32be(len(utf8(a))) || utf8(a) || u32be(len(utf8(b))) || utf8(b) || ...

A credential field binds `AAD(connection_id, field_name)`; a bucket entry binds
`AAD(group_id, key_id)`. An envelope moved between fields or between connections fails to
open even for a holder of the right key, so a writer that is compromised can replace a
credential but cannot promote one.

**Plain concatenation is a defect and was one here.** `connection_id || field_name` makes
`("conn", "1password")` and `("conn1", "password")` produce identical associated data, so an
envelope sealed for one opens under the other. That was harmless only while every component
happened to be fixed-width, which stops being true the moment a field name is tenant-chosen.
Every component is length-prefixed with a big-endian `u32` over its UTF-8 bytes, and
components are **never** canonicalised, trimmed or lower-cased: what is bound is the exact
byte string the caller passed, so a mismatch fails rather than being silently repaired.
Build one with `fieldAssociatedData` or `bucketAssociatedData` and with nothing else.

**Two info strings over one secret, salted by the tenant id.**

    key_id   = HKDF-SHA256(api_key, salt=utf8(tenant_id), info="socket0/v1/key-id",   16)
    wrap_key = HKDF-SHA256(api_key, salt=utf8(tenant_id), info="socket0/v1/tmk-wrap", 32)

**SHA-256, and the salt is the tenant id's exact UTF-8 bytes, uncanonicalised.** A tenant id
spelled with different case or hyphenation is a *different salt* and yields a key id that
finds nothing and a wrap key that opens nothing — with no error at the point of the mistake.
Canonicalising inside the derivation was rejected: it would silently repair a caller that is
confused about identity, and identity confusion is the thing this salt exists to prevent.

The salt is the **tenant id**, never the group's public half: the public half changes on
every rotation and `key_id` must survive it, or bucket lookup breaks halfway through the
operation that rotates it.

**The HKDF input is the raw 32 bytes**, never the display string. The prefix and the
checksum are packaging; changing them must not invalidate a key that already exists.

**The key display form is** `sk0_<live|test>_<43 chars base62 of the 32 bytes>_<6 chars
base62 of the CRC-32>` — 59 characters. Base62 is `0-9A-Za-z` in that order and CRC-32 is
the reflected IEEE polynomial `0xEDB88320`, `0xFFFFFFFF` init and final XOR. The checksum is
verified locally, before any request, because a wrong key produces an authentication-tag
failure that is deliberately indistinguishable from "wrong group", so the server can never
tell a user they typed it wrong and the client must.

**43 base62 characters encode more than 2^256**, so the parser refuses a body that decodes
above `2^256 - 1` rather than truncating it. The display regex cannot express that bound.

**`generateApiKey` is the only path from nothing to key material.** A key is never derived
from a password, chosen or influenced by a user, shortened, or regenerated from anything
reproducible, so no public renderer takes caller-supplied bytes.

**A public half, a private half and an API key are distinct types.** A private half and an
API key are 32 raw bytes, and an X25519 public half is too, so untyped they are mutually
substitutable and `seal(value, pair.privateKey, aad)` type-checks, runs, and produces an
envelope whose recipient is a public half nobody holds. (An X-Wing public half is 1216 bytes,
and its length is what names its algorithm.)
`PublicKey`, `PrivateKey` and `ApiKeyBytes` are branded with `unique symbol` keys and are
reachable only through `asPublicKey`, `asPrivateKey` and `asApiKeyBytes`.

**The bundle is never deserialised.** It is read in place through a `DataView` at computed
offsets. No object per record, no copy, no eager open.

**The index is open-addressed.** `2^k` slots with `2^k >= 4 x connection_count`, 8-byte
slots of `fingerprint uint32 || CONN offset uint32`; `bucket = uuid_low32 & (slots - 1)` and
`fingerprint = uuid_high32`; an offset of 0 means empty; linear probing on collision. **A
fingerprint miss must not read the CONN section.** A candidate match still verifies all
sixteen bytes of the id, because a 32-bit fingerprint is a filter and not a proof.

**A freshly loaded bundle is entirely sealed, and `readBundle` enforces it.** Every CONN
field descriptor and every GRUP private-half descriptor must read `state == 0` and
`plain_len == 0`, and `plain_len` may never exceed `sealed_len`. The checksum is unkeyed and
therefore forgeable by anyone who can write to the store, so without this check an attacker
overwrites a field's arena slot with bytes of their choosing, sets `plain_len`, sets `state`
to `1` and re-stamps a valid checksum — and the field reads back as attacker-chosen
plaintext with no cryptography executed at all. Sealing at load is what keeps a forged
bundle able to misroute a call but not to produce a credential.

**The checksum detects corruption, and in version 3 it covers the header.** 28 bytes of
SHA-256 at header offset 36, verified once at load by `view.verifyChecksum()`:

| Version | Checksum | Group record | Written |
|---|---|---|---|
| 1 | `SHA-256(bytes[64..])` | X25519, public half inline | on request |
| 2 | `SHA-256(bytes[64..])` | algorithm-named, public half in `STRS` | on request (X-Wing, opt-in) |
| 3 | `SHA-256(bytes[0..36] \|\| SHA-256(bytes[64..]))` | as version 1 | **by default** |

Versions 1 and 2 leave the header's `generation` (bytes 12–19) and `built_at` (24–31)
uncovered and unvalidated, so a flipped bit there loads as a valid bundle; the tests pin that
gap for them. Version 3 covers every header byte but the checksum field itself, and the body
goes in as its own digest, so the reader still never copies the bundle. Its bytes after the
header are identical to version 1's for the same input. The checksum is unkeyed in every
version: it catches truncation and bit rot, not tampering.

`writeBundle` stamps version 3 when `header.version` is omitted. A reader before 0.8.0 refuses
version 3 with `UnsupportedBundleVersionError`. **Roll out readers first:** writers pass
`version: 1` explicitly until every reader (relays, shards, the API) runs 0.8.0 or later, and
only then drop it. The header check protects only a reader that calls `view.verifyChecksum()`
at load; a reader that skips it gets nothing from version 3.

Release note for 0.8.0: the frozen vector `v1-version-3` in `vectors/vault-sdk-v1.json`
expected `UnsupportedBundleVersionError`. Under 0.8.0 that bundle loads, because version 3
shares version 1's layout, and fails `verifyChecksum()` instead. `vectors/vault-sdk-v2.json`
carries it as `v1-relabelled-version-3`.

**The write-back cache is the transport format.** Opened plaintext is written into the slot
its own ciphertext occupied — an envelope is always larger than its plaintext, by exactly 60
bytes for X25519 and 1148 for X-Wing, unconditionally, so it always fits. Write the bytes, then `plain_len`, then set
`state` to 1, synchronously, **publishing the flag last**. Write into the buffer you started
from, not the one that is active when the async unwrap finishes.

**Web Crypto only.** `globalThis.crypto.subtle`. No `node:crypto`, no wasm, no third-party
crypto library. X-Wing is the native `MLKEM768-X25519` algorithm where the runtime has one,
and a `HybridKem` the caller passes where it has not; this package ships no implementation of
it and never falls back to X25519 when it is missing.

## No dependencies

`dependencies`, `peerDependencies` and `optionalDependencies` are all empty, and that is a
security property before it is a packaging one. This package handles private key material,
so every transitive package would be a party that can read it — a supply-chain compromise
anywhere in the tree is a credential exfiltration, not a broken build. There is nothing in
the tree.

The crypto is Web Crypto (`globalThis.crypto.subtle`): no `node:crypto`, no wasm, no
third-party crypto library. `@noble/post-quantum` is pinned as a **dev** dependency, as an
independent X-Wing implementation for the tests; no shipped file imports it and CI asserts
the tarball neither names it nor declares a runtime dependency. That is also why the same build runs at the edge, in Node and
in a browser tab — Vault Playground is the same `dist/` this package publishes.

`sideEffects` is `false` and the package is ESM only, so a bundler drops what a caller does
not import. There is no `postinstall`, `install` or `prepare` script: installing this package
extracts files and runs no code.

The published JS is compiled with comments stripped and the declarations are compiled
separately with comments kept, because `removeComments` is not selective — one setting for
both passes deletes every hover doc a consumer sees, silently. So `dist/*.d.ts` stays the
documentation and `dist/*.js` stays the code. CI asserts both halves; a tarball whose
declarations lost their JSDoc fails the build.

| | packed | unpacked | imported graph | browser bundle |
|---|---:|---:|---:|---:|
| what it is | download | on disk | what `import` reads | minified + gzip |
| size | ~80 kB | ~296 kB | 15 modules | ~23 kB |

The CLI's `dist/cli/*.js` is in that on-disk figure and is never in the import graph — the
`exports` map publishes `"."` and nothing else, so `bin/s0bundle.js` is the only thing that
reaches it.

## Post-quantum: X-Wing (opt-in)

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

## Toolchain

Node 22+ (developed on v25.2.1, where Web Crypto is on `globalThis`). ESM only, ES2023,
`moduleResolution: "bundler"`. X-Wing is native on Node 24 and needs a `kem` on 22 and 25.

```
npm run typecheck   # tsc --noEmit, strictest practical settings
npm run lint        # biome check .
npm run test        # vitest run
npm run test:cov    # vitest run --coverage, thresholds at 100
npm run check       # typecheck && lint && test:cov
npm run build       # tsc -p tsconfig.build.json -> dist/ with declarations
```

CI runs the suite on Node 22 and 24, fails on 24 if a native X-Wing test was skipped, and runs
`interop/run.mjs`: Node 24 and an exactly pinned workerd seal and open each other's envelopes
and version 2 bundles (`WORKERD_BIN=... node interop/run.mjs` after `npm run build` and
`npm ci --prefix interop`). Official X-Wing test vectors (draft-11, Appendix C) and a frozen
envelope from an independent writer pin the format.

Coverage thresholds are 100% for lines, functions, branches and statements over `src/**`,
excluding tests and the `src/index.ts` barrel. A defect here writes credentials nobody can
ever read, and does it silently; that is what the gate is for.

`any`, `@ts-ignore`, `@ts-expect-error` and coverage-ignore comments are not used and must
not be introduced to make a gate pass.

## Certification and attestation

What this package can prove about itself, cheapest first, and how each proof is produced:
[docs/certification](docs/certification/README.md). Supply-chain and code-scanning checks run as
GitHub Actions (npm provenance since 0.4.0, CodeQL, OpenSSF Scorecard, Dependabot); the
steps a person has to do each have a guide there. Nothing here is a FIPS, Common Criteria or
third-party audit claim, and the guides say what not to claim.

## Status

Implemented, with `src/integration.test.ts` proving the modules against each other rather
than against fixtures: real X25519 groups, real API keys, real HKDF, a bundle emitted by
`writeBundle` and read back by `readBundle`, a real rotation, and the forged bundles the
reader has to refuse. X-Wing is implemented and tested but is **not yet a stored format**:
see [the catalog](#the-catalog-is-the-specification).
