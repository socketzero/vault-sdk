# Dictionary

This dictionary gives the terms of this project and their meanings. It
applies to each file.

| Term | Meaning |
|---|---|
| AAD | The data that the authentication tag makes safe from a change, but that the cipher does not encrypt. |
| AES-GCM | The cipher that encrypts and authenticates each field value. |
| AES-256-GCM | AES-GCM with a key of 256 bits. |
| algorithm | The procedure of a cipher or of a KEM. |
| arena | The region of a bundle that holds the envelopes of the fields. |
| authentication tag | The value that AES-GCM calculates to find a change to the ciphertext. |
| base62 | An encoding that uses the 62 characters `0-9`, `A-Z` and `a-z`. |
| bundle | The binary file that holds the sealed fields of a set of key groups, for a lookup in constant time. |
| ciphertext | The encrypted data. |
| decoy | An incorrect value that a test puts in the position of a correct value. |
| descriptor | An item of a bundle with a constant width that gives the position of a different item. |
| envelope | The sealed field value: a public key for one envelope only, the ciphertext and the authentication tag. |
| fingerprint | The hash of a public key that identifies the key. |
| generation | The sequence number of a bundle. Each new bundle has a larger generation. |
| HKDF | The key derivation function of RFC 5869. |
| HKDF-SHA256 | HKDF with the hash SHA-256. |
| HMAC | The keyed hash of RFC 2104. |
| K0 | The recovery key. It can open each key group of the tenant. |
| K1 | The private half of a key group. |
| K2 | The API key. It can unwrap K1. |
| KEM | A method that makes a shared secret for a public key. |
| key derivation | The procedure that calculates a key from a different key. |
| key group | A set of fields that one public key seals, and that its private key opens. |
| ML-KEM-768 | The KEM of FIPS 203, at security level 3. |
| noble | The JavaScript cryptography libraries `@noble/*`. |
| nonce | A value that the cipher uses one time only. |
| oracle | A function that a test calls to get the correct result. |
| plaintext | The data before encryption, or after decryption. |
| recovery key | The same key as K0. |
| region | A part of a bundle that starts at an offset that does not change. |
| rotation | The replacement of the keys of a key group. |
| salt | A random value that HKDF adds to the input. |
| shared secret | The value that the sender and the recipient calculate from their keys. |
| tenant | A user of the platform. Each tenant has different key groups. |
| UUID | An identifier of RFC 9562, with 128 bits. |
| vault | The encrypted store of the secrets of a tenant. |
| Web Crypto | The cryptography API of browsers and of JavaScript runtimes. |
| write-back | A change to the bytes of a bundle at the same position, after a field changes. |
| Wycheproof | The test vectors of the project `C2SP/wycheproof`. |
| X-Wing | The KEM that uses X25519 and ML-KEM-768 together. |
| X25519 | The function of RFC 7748 that makes a shared secret from two keys. |
| to publish | To make a file or a package available to its readers. |
| to unwrap | To decrypt a key that a different key encrypted. |
| to wrap | To encrypt a key with a different key. |
| npm | The package registry of JavaScript, and its program. |
| GitHub | The code host of this project. |
| README | The first document of a repository. |
| Socket0 | The platform that uses this SDK. |
| test vector | A set of inputs and the correct output, for a test. |
| attestation | A signed statement about a release file. |
| CodeQL | The tool of GitHub that finds defects in the code. |
| Dependabot | The tool of GitHub that makes a PR for each new dependency version. |
| FIPS | The security standards of NIST for cryptography. |
| OIDC | The protocol that the workflow uses to identify to npm. |
| OpenSSF | The open source security foundation. |
| provenance | A signed statement of the source and of the build of a package. |
| PR | A pull request on GitHub. |
| release-please | The tool that writes the release PRs and the changelog. |
| Scorecard | The security check of OpenSSF for a repository. |
| tarball | The compressed file of an npm package. |
| vulnerability | A defect that an attacker can use. |
| workflow | A file of GitHub that runs steps when a person pushes a commit or opens a PR. |
| trusted publishing | The npm method that lets a workflow publish a package with OIDC, without a token. |
| OpenSSL | The cryptography library that Node.js uses for Web Crypto. |
| Curve25519 | The elliptic curve of X25519. |
| X448 | The function of RFC 7748 that is like X25519, on a larger curve. |
| IV | The nonce of AES-GCM. |
| FIPS provider | The OpenSSL module that has a FIPS 140-3 validation. |
| CMVP | The NIST program that validates cryptographic modules. |
