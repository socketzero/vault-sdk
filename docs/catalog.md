# The catalog is the specification

Back to the [README](../README.md).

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
