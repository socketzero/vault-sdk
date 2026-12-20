# Vault Bundle: layout, checksum and rollout

The bundle invariants that fail silently when broken. Back to the [README](../README.md#invariants).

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
