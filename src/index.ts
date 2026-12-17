/**
 * `@socket0/vault-sdk` — the public surface.
 *
 * There are two tiers here, and the boundary between them is not decoration.
 *
 * **The contract** is the ten operations of `protocol/vault-operations`, listed
 * identically in its `transport.yaml`, exported under exactly the names those
 * documents use:
 *
 *   generateGroup, seal, open, wrap, unwrap, deriveKeyId, parseKey,
 *   rotateGroup, writeBundle, readBundle
 *
 * That table *is* the surface. Changing one of those ten is a protocol version.
 *
 * **Everything else** exported below is implementation reachable by a consumer,
 * not contract. The catalog says so in as many words: "A package may export more
 * than this — encoders, parsers, layout constants — but those are implementation
 * reachable by a consumer, not contract: they may change without the protocol
 * version changing, and no other component may depend on them."
 *
 * So `product/control-plane`, `product/data-plane` and the SDK's own callers
 * depend on the first block. Nothing outside this package may depend on the
 * second.
 *
 * No I/O, no globals, no ambient config — every input is an argument, which is
 * what makes one build safe in a shard, in the control plane and on a laptop.
 */

// ===========================================================================
// THE CONTRACT — the ten operations of protocol/vault-operations
// ===========================================================================

// deriveKeyId(apiKey, tenantId) — a distinct info string from the wrap key.
// parseKey(display) — shape and checksum, locally. Returns a result; never throws.
export { deriveKeyId, parseApiKey as parseKey } from "./api-key.js";
// writeBundle(input) — the publisher.
// readBundle(buffer) — a shard, and tooling. Views over the caller's buffer.
export { readBundle } from "./bundle/reader.js";
export { writeBundle } from "./bundle/writer.js";
// seal(value, groupPublicKey, aad) — needs no secret, which is what lets the
//   control plane store what it cannot read. A 1216-byte public half seals
//   X-Wing (opt-in); a 32-byte one X25519, as always.
// open(envelope, k1Private, aad) — the mirror; needs an unwrapped private half.
//   The envelope's tag picks the algorithm; a stated one that differs is refused.
export { open, seal } from "./envelope.js";
// generateGroup() — a new X25519 keypair (X-Wing with { algorithm }); the
//   private half is returned once.
// wrap(k1Private, apiKey, tenantId, groupId) / unwrap(entry, apiKey, tenantId,
//   groupId) — the bucket; tenantId is the HKDF salt, groupId binds the AAD.
// rotateGroup(oldPriv, fields, apiKeys, tenantId, groupId) — a new K1, every
//   field resealed and the bucket rebuilt, together or not at all.
export { generateGroup, rotateGroup, unwrap, wrap } from "./group.js";

// ===========================================================================
// IMPLEMENTATION — reachable, but not contract
// ---------------------------------------------------------------------------
// Everything past this line may change without a protocol version bump, and no
// other component may depend on it.
// ===========================================================================

// --- the API key format ----------------------------------------------------
//
// `generateApiKey` is the only path from nothing to key material. There is no
// exported bytes-to-display renderer: `datamodel/api-key` says a key is never
// derived from a password, chosen, influenced by a user or regenerated from
// anything reproducible, and a public renderer taking caller-supplied bytes is
// exactly the affordance that lets one be.
export {
  API_KEY_BODY_CHARS,
  API_KEY_BYTES,
  API_KEY_CHECKSUM_CHARS,
  API_KEY_DISPLAY_LENGTH,
  API_KEY_ENVIRONMENTS,
  API_KEY_ISSUER_PREFIX,
  API_KEY_SEPARATOR,
  deriveKeyIdHex,
  deriveWrapKey,
  generateApiKey,
  HKDF_INFO_KEY_ID,
  HKDF_INFO_WRAP_KEY,
  KEY_ID_BYTES,
  parseApiKey,
  WRAP_KEY_BYTES,
} from "./api-key.js";
// --- key-group bootstrap (protocol/tenant-management, bootstrap) -----------
//
// The one client-side operation that chains generateGroup, generateApiKey,
// wrap and sealRecovery behind an acknowledged custody notice, and registers
// the result through a `KeyGroupRegistrar` the caller passes in. The stock
// adapter takes `fetch` as an argument, so the package still does no ambient I/O.
export type {
  BootstrapOptions,
  BootstrappedKeyGroup,
  CustodyNotice,
  KeyGroupRegistrar,
  RegisteredApiKey,
  RegisteredKeyGroup,
  RegisterKeyGroupRequest,
  ReservedKeyGroupId,
} from "./bootstrap.js";
export {
  bootstrapKeyGroup,
  CustodyNotAcknowledgedError,
  custodyNotice,
  RegistrationOutcomeUnknownError,
  SECOND_KEY_RECOMMENDATION,
  ShownAlreadyError,
  ShowOnce,
} from "./bootstrap.js";
// --- the bundle ------------------------------------------------------------
//
// `decoyUnwrap` is offered, never imposed: lookup is synchronous and cannot
// perform the decoy itself, so running it on *every* miss path is
// `component/shard`'s duty, and a library cannot make a caller run it.
export * as layout from "./bundle/layout.js";
export { decoyUnwrap, readFieldDescriptor, writeBackPlaintext, zeroTail } from "./bundle/reader.js";
export { computeChecksum, measureBundle, writeBundleWithChecksum } from "./bundle/writer.js";
// --- encoders --------------------------------------------------------------
export {
  base62Decode,
  base62Encode,
  base64Decode,
  base64Encode,
  crc32,
  hexDecode,
  hexEncode,
  timingSafeEqual,
} from "./encoding.js";
// --- envelopes and associated data -----------------------------------------
//
// `fieldAssociatedData` and `bucketAssociatedData` build the length-prefixed
// AAD of `datamodel/sealed-secret/construction.md` and are the only sanctioned
// way to build one — every `seal` and `open` on the contract takes an
// `AssociatedData` the caller must have got from here.
//
// `isSealedEnvelope` and `containsSealedEnvelope` know every algorithm's tag,
// so a leak guard need not hard-code one and miss the other.
export type { KeyOptions, OpenOptions, SealOptions } from "./envelope.js";
export {
  AAD_LENGTH_PREFIX_BYTES,
  bucketAssociatedData,
  CONNECTION_UUID_BYTES,
  containsSealedEnvelope,
  derivePublicKey,
  ENVELOPE_OVERHEAD_BYTES,
  EPHEMERAL_PUBLIC_KEY_BYTES,
  envelopeOverhead,
  fieldAssociatedData,
  formatEnvelope,
  generateX25519KeyPair,
  HKDF_INFO_ENVELOPE,
  HKDF_INFO_HYBRID_ENVELOPE,
  HYBRID_ENVELOPE_OVERHEAD_BYTES,
  isSealedEnvelope,
  NONCE_BYTES,
  parseEnvelope,
  parseEnvelopeBytes,
  recoveryAssociatedData,
  TAG_BYTES,
} from "./envelope.js";
// --- key groups and buckets ------------------------------------------------
export type { RotateOptions } from "./group.js";
export { buildBucket, findBucketEntry, WRAPPED_PRIVATE_KEY_BYTES } from "./group.js";
// --- the hybrid KEM port ---------------------------------------------------
//
// X-Wing (X25519 + ML-KEM-768). `webCryptoHybridKem` is the default wherever a
// `kem` option is not given; where Web Crypto has no `MLKEM768-X25519` (Node 22,
// Safari, Workers without `webcrypto_modern_algorithms`) pass your own.
export type { HybridKem, HybridKemEncapsulation } from "./hybrid-kem.js";
export {
  webCryptoHybridKem,
  XWING_CIPHERTEXT_BYTES,
  XWING_SEED_BYTES,
  XWING_SHARED_SECRET_BYTES,
  XWING_WEB_CRYPTO_ALGORITHM,
} from "./hybrid-kem.js";
export type {
  BucketEntryDump,
  BundleDump,
  BundleStats,
  ConnectionDump,
  FieldDump,
  FilterDump,
  GroupDump,
  HeaderDump,
  InspectOptions,
  SectionDump,
  VerifyReport,
} from "./inspect.js";
// --- inspection: the bundle as JSON ----------------------------------------
//
// `datamodel/bundle` names a third party beside the writer and the shard —
// tooling that loads a generation to look at it. `inspectBundle` is that party,
// and it cannot decrypt: a sealed field renders as its envelope and its length,
// and plaintext appears only when a caller hands in a `revealed` map it
// computed itself. `bundleFromJSON` is the inverse, and a whole dump rebuilds
// byte-for-byte, which is what makes a dump usable as a golden vector.
export {
  BUNDLE_CAP_BYTES,
  BundleDumpError,
  bundleFromJSON,
  DUMP_FORMAT,
  DUMP_FORMAT_VERSION,
  inspectBundle,
  RECORD_BYTES,
  revealKey,
  SECTION_KINDS,
  verifyBundle,
} from "./inspect.js";
// --- the recovery entry (adr/0035) -----------------------------------------
//
// K1 sealed to the group's recovery key K0, whose private half the 24-word
// phrase encodes. `rotateGroup` writes one when given K0's public half.
export type { OpenRecoveryOptions, SealRecoveryOptions } from "./recovery.js";
export { openRecovery, sealRecovery } from "./recovery.js";
export type { HttpKeyGroupRegistrarOptions } from "./registrar-http.js";
export {
  httpKeyGroupRegistrar,
  httpKeyGroupRotator,
  KeyGroupRegistrarError,
  KeyGroupRegistrarResponseError,
} from "./registrar-http.js";
// --- remove-key (protocol/tenant-management, remove-key) ---------------------
//
// rotateGroup run end to end: refuse the last key, fetch-group, unwrap with a
// surviving key, rotate (with K0 when the group has one), commit-rotation.
// Rotation runs on the tenant's machine (socketzero/solution#28); the two
// routes go through a `KeyGroupRotator` the caller passes in.
export type {
  CommitRotationRequest,
  KeyGroupRotator,
  KeyRemovalRefusal,
  RemovedKey,
  RemoveKeyOptions,
  RotationMaterial,
} from "./remove-key.js";
export {
  KeyRemovalOutcomeUnknownError,
  KeyRemovalRefusedError,
  removeKey,
  rotationProof,
} from "./remove-key.js";
// --- branded key material: the only way to make a key out of bytes ---------
//
// A public half, a private half and an API key are distinct types, so
// `seal(value, pair.privateKey, aad)` does not compile. A public half is 32
// bytes (X25519) or 1216 (X-Wing); `sealAlgorithmOf` says which. The
// brands are `unique symbol` keys and cannot be spelled by a caller, so bytes
// that arrived over a wire have to come back through these three constructors —
// which is the point of them.
export {
  API_KEY_MATERIAL_BYTES,
  asApiKeyBytes,
  asPrivateKey,
  asPublicKey,
  requireApiKey,
  sealAlgorithmOf,
  X25519_PRIVATE_KEY_BYTES,
  X25519_PUBLIC_KEY_BYTES,
  XWING_PUBLIC_KEY_BYTES,
} from "./types.js";

// --- types -----------------------------------------------------------------

export type {
  ApiKeyBytes,
  ApiKeyEnvironment,
  ApiKeyMaterial,
  ApiKeyParseFailure,
  AssociatedData,
  BucketEntry,
  BucketEntryView,
  BucketIdentity,
  BundleHeader,
  BundleHeaderInput,
  BundleInput,
  BundleView,
  ConnectionInput,
  ConnectionRecord,
  EnvelopeParts,
  FieldDescriptor,
  FieldIdentity,
  FilterArgsView,
  FilterInput,
  GroupKeyPair,
  GroupRotation,
  KeyGroup,
  KeyGroupView,
  ParsedApiKey,
  PrivateKey,
  PublicKey,
  SealAlgorithm,
  SealedEnvelope,
  SealedField,
  SectionEntry,
  SectionKindName,
  VisibleValue,
} from "./types.js";
export {
  ApiKeyFormatError,
  BundleCapacityError,
  BundleFormatError,
  EnvelopeFormatError,
  FieldState,
  HYBRID_SEAL_ALGORITHM,
  HybridKemUnavailableError,
  SEAL_ALGORITHM,
  SEAL_ALGORITHMS,
  UnsupportedBundleVersionError,
  VaultDecryptionError,
  VaultError,
} from "./types.js";
