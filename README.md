# @socket0/vault-sdk

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/socketzero/vault-sdk/badge)](https://scorecard.dev/viewer/?uri=github.com/socketzero/vault-sdk)
[![CodeQL](https://github.com/socketzero/vault-sdk/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/socketzero/vault-sdk/actions/workflows/codeql.yml)
[![CI](https://github.com/socketzero/vault-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/socketzero/vault-sdk/actions/workflows/ci.yml)
[![npm provenance](https://img.shields.io/badge/provenance-SLSA_v1-4A56C0)](https://www.npmjs.com/package/@socket0/vault-sdk#provenance)
[![Socket](https://socket.dev/api/badge/npm/package/@socket0/vault-sdk)](https://socket.dev/npm/package/@socket0/vault-sdk)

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

Vault SDK is the one implementation of the Socket0 vault. It holds the envelope,
the key group and its bucket, the API key format, and the Vault Bundle (the
binary file a relay reads). It does no I/O and keeps no globals. Each input is
an argument. One build is safe at the edge, in the control plane and on a
laptop.

Three parties call it and must agree byte for byte. The control plane seals a
field with a group's public half. The relay unwraps the private half with an API
key and opens the field. A tenant's own code generates a group, wraps it under a
new API key and seals a credential before it is sent. If two of them disagree,
one party writes a credential that another cannot read. You find out weeks
later, on a first relayed call, when the plaintext is gone.

- **npm**: <https://www.npmjs.com/package/@socket0/vault-sdk>
- **Source**: <https://github.com/socketzero/vault-sdk>
- **Vault Playground**: <https://vault.socket0.com>
  ([source](https://github.com/socketzero/vault-playground))
- **Video**: <https://youtu.be/3Z7Mkl24-x4> (71 seconds)

[![Vault SDK in 71 seconds: seal secrets so your own server can't read them](https://img.youtube.com/vi/3Z7Mkl24-x4/maxresdefault.jpg)](https://youtu.be/3Z7Mkl24-x4)

## Install

```sh
npm install @socket0/vault-sdk
```

Node 22 or later, or any runtime with Web Crypto. ESM only. No dependencies.

## Use it

```ts
import { fieldAssociatedData, generateApiKey, generateGroup, open, seal, unwrap, wrap } from "@socket0/vault-sdk";

// A new X25519 key group. Keep the private half secret.
const group = await generateGroup();
// The only way to make key material.
const apiKey = generateApiKey("live");
// Store this bucket entry: the private half wrapped under the API key.
const entry = await wrap(group.privateKey, apiKey.bytes, "tenant-1", "group-1");

// Sealing needs only the public half.
const aad = fieldAssociatedData(crypto.getRandomValues(new Uint8Array(16)), "password");
const envelope = await seal(new TextEncoder().encode("hunter2"), group.publicKey, aad);

// Opening needs the API key.
const k1 = await unwrap(entry, apiKey.bytes, "tenant-1", "group-1");
const plain = await open(envelope, k1, aad); // Uint8Array
```

To seal, you need only a public half. To open, you need an API key that somebody
holds.

## Try it before you depend on it

**[Vault Playground](https://vault.socket0.com)** runs this package in the
browser. It is not a mock. Web Crypto makes real X25519 groups and real API keys
in the tab, `writeBundle` writes the bytes on the right, and `readBundle` reads
them back. Nothing is uploaded.

[![Vault Playground: a vault on the left, its binary bundle on the right](https://vault.socket0.com/shots/playground.png)](https://vault.socket0.com)

## The surface

`protocol/vault-operations` names **ten** operations. They are exported from
`src/index.ts` under exactly those names:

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

That table is the contract. Every added parameter is optional and defaults to
X25519. The package exports more (encoders, parsers, layout constants, the error
taxonomy), but that is not contract. Rotation is one operation, and a group can
have a recovery key (K0). Details: [docs/surface.md](docs/surface.md).

## Invariants

These are not preferences. Each fails silently if broken. The full text is in
[docs/invariants.md](docs/invariants.md) and [docs/bundle.md](docs/bundle.md).

- **You seal with no secret.** `seal()` takes a public key. No code path seals
  with a private half.
- **The associated data binds identity and is length-prefixed.** An envelope
  moved to another field or connection fails to open. Components are never
  trimmed or lower-cased.
- **One secret, two info strings, salted by the tenant id.** The salt is the
  exact UTF-8 bytes of the tenant id and is never the group's public half, which
  changes on every rotation.
- **Distinct types.** `PublicKey`, `PrivateKey` and `ApiKeyBytes` are branded,
  so you cannot pass one for another.
- **A loaded Vault Bundle is entirely sealed.** `readBundle` refuses a bundle
  with plaintext state set, because the checksum is unkeyed and anyone with
  write access can forge it.
- **Bundle version 3 checksums the whole header.** Roll out readers first. See
  [docs/bundle.md](docs/bundle.md).
- **Web Crypto only.** No `node:crypto`, no wasm, no third-party crypto library.

## No dependencies

`dependencies`, `peerDependencies` and `optionalDependencies` are all empty.
This is a security property: every transitive package would be a party that can
read private key material. There is no `postinstall`, `install` or `prepare`
script. Sizes and the build rules: [docs/dependencies.md](docs/dependencies.md).

## Post-quantum: X-Wing (opt-in)

An opt-in hybrid envelope (X25519 with ML-KEM-768) protects stored data from a
future quantum computer. The default is still X25519. Details and migration
order: [docs/post-quantum.md](docs/post-quantum.md).

Statement: X-Wing per draft-connolly-cfrg-xwing-kem-11 with ML-KEM-768
(FIPS 203). The draft is not an IETF standard. It is opt-in. The default
envelope is X25519. The SDK has no signatures, thus no post-quantum signature
claim.
Sources and limits: [docs/post-quantum.md](docs/post-quantum.md#statement).

**The catalog does not yet describe X-Wing or bundle version 2.** Do not write
the hybrid format in production before the ADR
([socketzero/solution#72](https://github.com/socketzero/solution/issues/72)) is
accepted. The catalog is the specification, and when the code and the catalog
disagree the code is a defect: [docs/catalog.md](docs/catalog.md).

## FIPS

This SDK is not FIPS validated. It calls Web Crypto for X25519, X-Wing
(opt-in), HKDF-SHA256 and AES-256-GCM, and has no other cryptographic code.

On Node.js with an OpenSSL FIPS provider, the runtime runs these calls in that
module. The default X25519 key agreement and the X-Wing key agreement are not
approved algorithms. The SDK makes its AES-GCM nonces itself. Thus the SDK as
a whole does not operate in an approved mode.

Sources and limits: [docs/fips.md](docs/fips.md).

## Toolchain

Node 22+, ESM only. `npm run check` runs typecheck, lint and tests with 100%
coverage thresholds. CI also runs interop tests against a pinned workerd. See
[docs/development.md](docs/development.md).

## Certification and attestation

What this package can prove about itself, and how each proof is made:
[docs/certification](docs/certification/README.md). Supply-chain and
code-scanning checks run as GitHub Actions: npm provenance since 0.4.0, CodeQL,
OpenSSF Scorecard and Dependabot. The badges above link to that evidence.
Nothing here is a FIPS, Common Criteria or third-party audit claim.

The scope of what we say about FIPS is in [docs/fips.md](docs/fips.md).
The scope of the post-quantum claim is in
[docs/post-quantum.md](docs/post-quantum.md#statement). The OpenSSF
Best Practices badge is not yet registered. Its answers are ready
([answers](docs/certification/best-practices-answers.md)). To report a
vulnerability, see [SECURITY.md](SECURITY.md).
To send a change, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Status

Implemented. `src/integration.test.ts` tests the modules against each other and
not against fixtures. It uses real groups, real API keys, real HKDF and a real
rotation. It also uses the forged bundles that the reader must refuse. X-Wing is
implemented and tested but is not yet a stored format.
