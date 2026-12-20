# Test vectors

Two kinds live here. Neither ships in the npm package (`files` is `dist` and `bin`).

## `vault-sdk-v2.json`: this library's own known-answer vectors

For anyone writing another implementation of the Socket0 vault formats. Version 2
of this file covers:

- envelopes `x25519-hkdf-aesgcm` and `xwing-hkdf-aesgcm`, with intermediate values
  (shared secret, content key, nonce) and 14 must-fail cases;
- the API key display form, `key_id` and `wrap_key`, and one must-fail case per
  parse failure reason;
- bucket entries (K1 wrapped under an API key);
- bundles version 1, 2 and 3, and must-fail bundles, including version 3 bundles with
  a flipped bit in `generation` or `built_at` (which versions 1 and 2 do not detect).
  `covers.bundleChecksum` states each version's checksum construction.

Byte strings are lowercase hex unless the key says `base64`. Each invalid entry
names the error a conforming implementation raises (`VaultDecryptionError`,
`EnvelopeFormatError`, `BundleFormatError`, `UnsupportedBundleVersionError`, or an
API key parse `reason`); a bundle with `"checksum": false` loads but fails
checksum verification.

`src/published-vectors.fixture.ts` computes every envelope, bucket entry and API
key without importing the SDK's envelope, group, API key or encoding code. The
version 3 bundle is the version 1 golden bundle with its version and checksum
rewritten there with bare Web Crypto. The one exception is the version 2 bundle: it is laid out by the SDK's own
`bundle/writer.ts` (which uses `encoding.ts`) around those independent values,
so a layout bug shared by the writer and the reader would not show up there.
`src/published-vectors.test.ts`
checks that the file is exactly the generator's output and that the SDK agrees
with every entry. To regenerate after a deliberate format change:

    VAULT_SDK_WRITE_VECTORS=1 npx vitest run src/published-vectors.test.ts
    npx biome format --write vectors/vault-sdk-v2.json

A breaking format change gets a new file (`vault-sdk-v3.json`); earlier ones stay.

## `vault-sdk-v1.json`: the previous edition, frozen

Published with 0.7.0, before bundle version 3. Kept byte for byte (its SHA-256 is
pinned in the test) and still checked against the SDK. One entry no longer holds:
`v1-version-3` expected `UnsupportedBundleVersionError`, and version 3 now exists
with version 1's layout, so that bundle loads and fails checksum verification
instead (it is `v1-relabelled-version-3` in `vault-sdk-v2.json`).

## `wycheproof/` and `cctv/`: third-party vectors

Vendored byte for byte and pinned in `SOURCES.json` (upstream commit, URL and
SHA-256 of each file). `src/upstream-vectors.test.ts` refuses a file whose hash
differs, then runs every vector through the Web Crypto calls the SDK makes.

| File | Upstream | What it checks |
| --- | --- | --- |
| `wycheproof/testvectors_v1/x25519_test.json` | C2SP/wycheproof | X25519, through Web Crypto and through `open` |
| `wycheproof/testvectors_v1/hkdf_sha256_test.json` | C2SP/wycheproof | HKDF-SHA256 |
| `wycheproof/testvectors_v1/aes_gcm_test.json` | C2SP/wycheproof | AES-256-GCM (the 256-bit-key groups) |
| `wycheproof/testvectors_v1/mlkem_768_test.json` | C2SP/wycheproof | ML-KEM-768 decapsulation, where the runtime has it |
| `cctv/ML-KEM/modulus/ML-KEM-768.txt.gz` | C2SP/CCTV | invalid ML-KEM-768 encapsulation keys are refused |

`.github/workflows/vectors-watch.yml` checks weekly whether any of these files, or
the X-Wing draft revision in `src/xwing-vectors.fixture.ts`, moved upstream, and
opens one issue if so. To re-vendor: download each file at the new commit,
update `commit`, `commitDate`, `url` and `sha256` in `SOURCES.json`, and run
`npm run check`. A vector that then fails is a finding to report, not a test to edit.
