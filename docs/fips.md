# FIPS statement

Back to the [README](../README.md). Checked on 2026-12-21.

This SDK is not FIPS validated. It holds no FIPS 140-3 certificate. This
page gives the scope of what you can say about it.

## What the SDK does

The SDK has no cryptographic code of its own. Each primitive runs through
Web Crypto (`globalThis.crypto.subtle`). The source is `src/envelope.ts` and
`src/hybrid-kem.ts`.

| Operation | Web Crypto call | Default envelope | X-Wing envelope |
|---|---|---|---|
| Key agreement | X25519 `deriveBits` | yes | no |
| Key encapsulation | `MLKEM768-X25519` | no | yes |
| Key derivation | HKDF with SHA-256 | yes | yes |
| Encryption | AES-GCM with a 256-bit key | yes | yes |

The default envelope uses X25519. The X-Wing envelope is opt-in. A caller
can also give the SDK its own `kem` object for X-Wing. Then the code of the
caller does the key encapsulation, and this statement does not cover it.
No other cryptographic code is in the package.

## What a validated module gives

Node.js runs Web Crypto through OpenSSL. Node.js is not FIPS validated.
A validation belongs to one OpenSSL module that you deploy as its security
policy says. Node.js uses the module only if you load the OpenSSL FIPS
provider and start FIPS mode. The options are `--enable-fips`,
`--force-fips` and `crypto.setFips(true)`. The build and the configuration
of OpenSSL decide the result.

One example is the OpenSSL FIPS Provider 3.1.2, certificate #4985,
validated on 2025-03-11. The certificate lists AES-GCM and
`KDA HKDF SP800-56Cr2` as approved algorithms "when operated in approved
mode".

The SDK has not been tested on this module. Its test suite did not run on a
Node.js with FIPS mode.

```text
Node.js, section "FIPS mode":
https://nodejs.org/docs/latest-v24.x/api/crypto.html
OpenSSL announcement:
https://openssl-library.org/post/2025-03-11-fips-140-3
CMVP certificate 4985:
https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4985
```

## What is not approved

**X25519 is not an approved key agreement.** SP 800-186 (February 2023)
lists Curve25519 as a curve. It does not make X25519 an approved scheme.
Implementation Guidance C.K, resolution 5, says that the X25519 and X448
key agreement schemes "are not compliant to SP 800-56Arev3".

In July 2025 NIST wrote that it did not propose to approve X25519 for
SP 800-56A. In January 2026 NIST decided to update SP 800-56A Rev. 3. The
text of that decision does not name X25519.

```text
SP 800-186:
https://doi.org/10.6028/NIST.SP.800-186
Implementation Guidance, version of 2026-12-03:
https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf
NIST proposal, 2025-07-29:
https://www.nist.gov/news-events/news/2025/07/nist-proposes-update-sp-800-56a-and-revise-sp-800-56c
NIST decision, 2026-01-06:
https://csrc.nist.gov/news/2026/nist-to-revise-key-establishment-recommendations
```

**The default envelope has no approved key agreement.** The module lists
HKDF as `KDA HKDF SP800-56Cr2`. The input of HKDF here is a secret from
X25519. Thus the key derivation is not part of an approved scheme.

**The SDK makes the AES-GCM nonce.** The SDK makes a random nonce of 96 bits
with `getRandomValues` and gives it to Web Crypto. For encryption,
Implementation Guidance C.H wants the module to make the nonce.
It also accepts a reviewed protocol that makes it.
The security policy of certificate #5586 lists "AES GCM encryption with
external IV" as non-approved. It says that a caller must not import an IV for
encryption in approved mode.

We read the policy of certificate #5586 (document version 1.3). We did not
read the policy of certificate #4985. The rule can differ.

```text
OpenSSL FIPS Provider security policy, certificate 5586:
https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf
```

**A module can refuse X25519.** The policy of #5586 lists X25519 as
non-approved. It allows X25519 only inside the `X25519MLKEM768` hybrid.
Thus the default envelope can fail on a runtime that enforces FIPS mode.
We did not test this.

X-Wing is not the `X25519MLKEM768` hybrid. Only a test laboratory can say if
a module accepts it.

## The statement

Use only this text:

> This SDK is not FIPS validated.
> It calls Web Crypto for X25519, X-Wing (opt-in), HKDF-SHA256 and
> AES-256-GCM. It has no other cryptographic code.
> On Node.js with an OpenSSL FIPS provider, the runtime runs these calls in
> that module.
>
> The default X25519 key agreement and the X-Wing key agreement are not
> approved algorithms.
> The SDK makes its AES-GCM nonces itself.
> Thus the SDK as a whole does not operate in an approved mode.

This text is longer than the wording in the
[guide](certification/fips-statement.md). The guide says that AES-256-GCM and
HKDF-SHA256 run "in a FIPS 140-3 validated module". The sources above do not
support that sentence without these limits. Precision is more important
than a short text here.

Do not write "FIPS validated", "FIPS compliant", "FIPS approved" or "CNSA 2.0
compliant". Do not imply that the SDK holds a certificate.

## Other runtimes

Cloudflare Workers cannot enable FIPS mode. We did not read that page again on
2026-12-21. The source is the page `workers/runtime-apis/nodejs/crypto` of
developers.cloudflare.com.

We make no claim about browsers or other runtimes.

## Open decision

The owner has not decided if the SDK adds an opt-in suite of approved
algorithms. The suite can use P-256, P-384 or ML-KEM alone. It must make the
AES-GCM nonce in the module. The decision shows if regulated buyers can
accept the SDK.
