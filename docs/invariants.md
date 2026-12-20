# Vault SDK invariants

These are not preferences. Each of them fails silently if broken. The short list is in the
[README](../README.md#invariants); the bundle's own invariants are in [bundle.md](bundle.md).

**There are two envelopes, and the default is `x25519-hkdf-aesgcm`.** Payload is
`eph_pub(32) || nonce(12) || ciphertext || tag(16)`, serialised as `"<alg>:<base64>"`.
The content key is `HKDF-SHA256(ikm=X25519(eph.priv, group_pub), salt=eph.pub || group_pub,
info="socket0/v1", 32)`. The other, `xwing-hkdf-aesgcm`, is opt-in and described
[in post-quantum.md](post-quantum.md). The tag in front of the payload names the algorithm; a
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

**Web Crypto only.** `globalThis.crypto.subtle`. No `node:crypto`, no wasm, no third-party
crypto library. X-Wing is the native `MLKEM768-X25519` algorithm where the runtime has one,
and a `HybridKem` the caller passes where it has not; this package ships no implementation of
it and never falls back to X25519 when it is missing.
