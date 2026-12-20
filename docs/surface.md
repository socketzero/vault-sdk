# The surface: rotation and the recovery key

The ten operations are in the [README](../README.md#the-surface). This page holds the detail.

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
