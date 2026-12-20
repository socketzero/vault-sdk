/**
 * The envelope, exactly as `datamodel/sealed-secret/construction.md` states it.
 *
 *     eph        = X25519.generate()
 *     shared     = X25519(eph.priv, group_pub)
 *     key        = HKDF-SHA256(ikm=shared, salt=eph.pub || group_pub, info="socket0/v1", 32)
 *     nonce      = random(12)
 *     ct || tag  = AES-256-GCM(key, nonce, plaintext, aad=AAD(connection_id, field_name))
 *     envelope   = "x25519-hkdf-aesgcm:" + b64(eph.pub || nonce || ct || tag)
 *
 * And the opt-in hybrid, X-Wing (X25519 + ML-KEM-768), one encapsulation per
 * envelope, chosen by the recipient's public half (1216 bytes, not 32):
 *
 *     (ss, kem_ct) = X-Wing.Encapsulate(group_pub)
 *     key        = HKDF-SHA256(ikm=ss, salt=kem_ct || group_pub, info="socket0/v2", 32)
 *     nonce      = random(12)
 *     ct || tag  = AES-256-GCM(key, nonce, plaintext, aad)       aad unchanged
 *     envelope   = "xwing-hkdf-aesgcm:" + b64(kem_ct || nonce || ct || tag)
 *
 * X-Wing goes through a `HybridKem` port (`hybrid-kem.ts`): Web Crypto's own
 * by default, the caller's `kem` where the runtime has none. Never a silent
 * fallback to X25519.
 *
 * Web Crypto only — `globalThis.crypto.subtle`. No `node:crypto`, no wasm, no
 * third-party crypto library.
 *
 * **`seal` takes a public key.** There is no code path in this module that
 * seals using a private half, which is `adr/0008-per-tenant-root-keypair`
 * expressed as a function signature.
 */

import { base64Decode, base64Encode, utf8Encode } from "./encoding.js";
import {
  type HybridKem,
  kemDecapsulate,
  kemEncapsulate,
  kemPublicKey,
  webCryptoHybridKem,
  XWING_CIPHERTEXT_BYTES,
} from "./hybrid-kem.js";
import type {
  AssociatedData,
  EnvelopeParts,
  GroupKeyPair,
  PrivateKey,
  PublicKey,
  SealAlgorithm,
  SealedEnvelope,
} from "./types.js";
import {
  asPrivateKey,
  asPublicKey,
  EnvelopeFormatError,
  HYBRID_SEAL_ALGORITHM,
  SEAL_ALGORITHM,
  SEAL_ALGORITHMS,
  VaultDecryptionError,
  VaultError,
  X25519_PRIVATE_KEY_BYTES,
  X25519_PUBLIC_KEY_BYTES,
  XWING_PUBLIC_KEY_BYTES,
} from "./types.js";

/** `eph_pub`. */
export const EPHEMERAL_PUBLIC_KEY_BYTES = 32;
/** `nonce`. */
export const NONCE_BYTES = 12;
/** `gcm_tag`. */
export const TAG_BYTES = 16;
/**
 * `32 + 12 + 16`. AES-GCM is a stream mode, so the ciphertext is exactly the
 * plaintext's length: an envelope is always exactly 60 bytes larger than the
 * secret inside it, unconditionally, at every size. This is what makes the
 * bundle's in-place write-back cache possible at all.
 */
export const ENVELOPE_OVERHEAD_BYTES = 60;
/**
 * `1120 + 12 + 16`: the X-Wing envelope's fixed overhead. As constant as the
 * X25519 one, so the in-place write-back still fits, with a larger margin.
 */
export const HYBRID_ENVELOPE_OVERHEAD_BYTES = 1148;
/** The HKDF info string for the content key. */
export const HKDF_INFO_ENVELOPE = "socket0/v1";
/** The HKDF info string for the hybrid content key: never the same key as v1's. */
export const HKDF_INFO_HYBRID_ENVELOPE = "socket0/v2";
/** The X25519 base point, used to recover a public half from a private one. */
export const X25519_BASE_POINT_BYTES = 32;
/** A connection id is a UUID: sixteen raw bytes. */
export const CONNECTION_UUID_BYTES = 16;
/** Every associated-data component carries a big-endian `u32` length prefix. */
export const AAD_LENGTH_PREFIX_BYTES = 4;

// ---------------------------------------------------------------------------
// Module-private constants
// ---------------------------------------------------------------------------

/** Raw X25519 scalars and points are both 32 bytes. */
const X25519_KEY_BYTES = 32;

/** AES-GCM tag length is quoted in bits by Web Crypto and in bytes by the format. */
const TAG_BITS = TAG_BYTES * 8;

/** HKDF-SHA256 output for the content key, in bits. */
const CONTENT_KEY_BITS = 256;

const X25519_ALGORITHM = { name: "X25519" } as const;

/**
 * `u = 9`, little-endian, zero-padded to 32 bytes.
 *
 * Web Crypto exposes no "scalar to public key" call, so recovering a public
 * half from a private one is spelled as an ECDH against the base point — which
 * is what `X25519(priv, basepoint)` means arithmetically anyway.
 */
const X25519_BASE_POINT = Uint8Array.from({ length: X25519_BASE_POINT_BYTES }, (_unused, index) =>
  index === 0 ? 9 : 0,
);

/**
 * The fixed DER preamble of a PKCS#8 X25519 private key (OID 1.3.101.110),
 * followed by the 32 raw scalar bytes.
 *
 * Web Crypto cannot import a raw private scalar — only `pkcs8` or `jwk`, and
 * `jwk` (RFC 8037) demands the public half we are often trying to recover. So
 * the SDK keeps raw scalars, as every other Socket0 implementation does, and
 * re-wraps them here at the boundary.
 */
const PKCS8_X25519_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

/** An algorithm tag long enough to identify itself is short enough to quote. */
const ALGORITHM_QUOTE_LIMIT = 32;

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

/**
 * Present a view to Web Crypto, which accepts no view over a `SharedArrayBuffer`.
 *
 * The overwhelmingly common case rebinds the same bytes as a new view and copies
 * nothing; only a genuinely shared buffer is copied, because the alternative is
 * an opaque `DataError` from `subtle`.
 */
function asBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return bytes.buffer instanceof ArrayBuffer
    ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    : Uint8Array.from(bytes);
}

/** Concatenate views into one fresh buffer. */
function concatBytes(...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const part of parts) {
    total += part.length;
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  return joined;
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

/**
 * Reject a key of the wrong size before Web Crypto turns it into an opaque
 * `DataError`. A wrong-sized key is a caller bug, not a decryption failure, and
 * must not be reported as one — the two need different fixes.
 */
function assertX25519KeyLength(key: Uint8Array, role: string): Uint8Array {
  if (key.length !== X25519_KEY_BYTES) {
    throw new VaultError(`${role} must be ${X25519_KEY_BYTES} raw bytes, received ${key.length}`);
  }
  return key;
}

// ---------------------------------------------------------------------------
// Key import and derivation
// ---------------------------------------------------------------------------

function importPublicKey(publicKey: Uint8Array): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    "raw",
    asBufferSource(assertX25519KeyLength(publicKey, "an X25519 public key")),
    X25519_ALGORITHM,
    false,
    [],
  );
}

function importPrivateKey(privateKey: Uint8Array): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    "pkcs8",
    concatBytes(PKCS8_X25519_PREFIX, assertX25519KeyLength(privateKey, "an X25519 private key")),
    X25519_ALGORITHM,
    false,
    ["deriveBits"],
  );
}

/** `X25519(priv, basepoint)`, for a scalar that is already a `CryptoKey`. */
async function publicKeyOf(privateKey: CryptoKey): Promise<Uint8Array> {
  const basePoint = await importPublicKey(X25519_BASE_POINT);
  return new Uint8Array(
    await globalThis.crypto.subtle.deriveBits(
      { ...X25519_ALGORITHM, public: basePoint },
      privateKey,
      X25519_KEY_BYTES * 8,
    ),
  );
}

/**
 * `X25519(priv, pub)`, the 32-byte shared secret.
 *
 * @throws {VaultError} when the runtime refuses the derivation, or when the
 *   secret is all zero, which a low-order public half
 *   produces and anyone can compute (RFC 7748 section 6.1). Web Crypto's
 *   `deriveBits` must throw there itself, but Wycheproof calls the zero output
 *   acceptable and a runtime may follow it; the SDK does not rely on either.
 *   `open` turns this into its one `VaultDecryptionError`.
 */
async function x25519SharedSecret(
  privateKey: CryptoKey,
  peerPublicKey: CryptoKey,
): Promise<ArrayBuffer> {
  let secret: ArrayBuffer;
  try {
    secret = await globalThis.crypto.subtle.deriveBits(
      { ...X25519_ALGORITHM, public: peerPublicKey },
      privateKey,
      X25519_KEY_BYTES * 8,
    );
  } catch {
    // A runtime that follows the Web Crypto spec throws a raw `OperationError`
    // here on a low-order point; it leaves as the same `VaultError` as the
    // zero check below, never as a DOMException.
    throw new VaultError("X25519 refused the public key: a low-order point");
  }
  if (isAllZero(new Uint8Array(secret))) {
    throw new VaultError("X25519 produced the all-zero shared secret: a low-order public key");
  }
  return secret;
}

/**
 * Whether every byte is zero, in time that depends only on the length: every
 * byte is read and OR-ed in, with no early exit, so the position of the first
 * non-zero byte of a secret does not show.
 */
function isAllZero(bytes: Uint8Array): boolean {
  let accumulated = 0;
  for (const byte of bytes) accumulated |= byte;
  return accumulated === 0;
}

/**
 * `HKDF-SHA256(ikm=shared, salt=encapsulation || group_pub, info, 32)`.
 *
 * The salt is the transcript of the exchange, so a content key is bound to both
 * halves that produced it: the same encapsulation replayed against a different
 * group derives an unrelated key rather than a related one.
 */
async function deriveContentKey(
  sharedSecret: ArrayBuffer | Uint8Array<ArrayBuffer>,
  encapsulation: Uint8Array,
  recipientPublicKey: Uint8Array,
  info: string,
): Promise<CryptoKey> {
  const subtle = globalThis.crypto.subtle;
  const extractionKey = await subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveBits"]);
  const contentKeyBits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: concatBytes(encapsulation, recipientPublicKey),
      info: utf8Encode(info),
    },
    extractionKey,
    CONTENT_KEY_BITS,
  );
  return subtle.importKey("raw", contentKeyBits, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

/**
 * The algorithm a recipient's public half seals with, or a loud `VaultError`.
 * The length is the only thing that says which, so a wrong length is a caller
 * bug, never a decryption failure.
 */
function publicKeyAlgorithm(publicKey: Uint8Array, role: string): SealAlgorithm {
  if (publicKey.length === X25519_PUBLIC_KEY_BYTES) return SEAL_ALGORITHM;
  if (publicKey.length === XWING_PUBLIC_KEY_BYTES) return HYBRID_SEAL_ALGORITHM;
  throw new VaultError(
    `${role} must be ${X25519_PUBLIC_KEY_BYTES} (X25519) or ${XWING_PUBLIC_KEY_BYTES} (X-Wing) raw bytes, received ${publicKey.length}`,
  );
}

/**
 * The algorithm a caller asked for, X25519 when it asked for none.
 *
 * @throws {VaultError} for a name this library does not speak, which only an
 *   untyped caller can pass.
 */
export function requestedAlgorithm(algorithm: SealAlgorithm | undefined): SealAlgorithm {
  if (algorithm === undefined) return SEAL_ALGORITHM;
  if (!SEAL_ALGORITHMS.includes(algorithm)) {
    throw new VaultError(
      `unsupported algorithm "${String(algorithm).slice(0, ALGORITHM_QUOTE_LIMIT)}"`,
    );
  }
  return algorithm;
}

/** Bytes the key exchange takes at the front of a payload. */
function encapsulationBytes(algorithm: SealAlgorithm): number {
  if (algorithm === SEAL_ALGORITHM) return EPHEMERAL_PUBLIC_KEY_BYTES;
  if (algorithm === HYBRID_SEAL_ALGORITHM) return XWING_CIPHERTEXT_BYTES;
  throw new EnvelopeFormatError(
    `unsupported envelope algorithm "${String(algorithm).slice(0, ALGORITHM_QUOTE_LIMIT)}"`,
  );
}

// ---------------------------------------------------------------------------
// Public surface
// ---------------------------------------------------------------------------

/** Generate an ephemeral or long-lived X25519 keypair, exported as raw bytes. */
export async function generateX25519KeyPair(): Promise<GroupKeyPair> {
  // An X25519 private key is 32 uniform random bytes; clamping happens inside
  // the scalar multiplication, so there is no key-generation step to delegate.
  const privateKey = asPrivateKey(randomBytes(X25519_KEY_BYTES));
  return { privateKey, publicKey: await derivePublicKey(privateKey) };
}

/** Which algorithm a key operation is for, and the KEM to do X-Wing with. */
export interface KeyOptions {
  /** Default `SEAL_ALGORITHM` (X25519). */
  readonly algorithm?: SealAlgorithm;
  /** Default `webCryptoHybridKem`. Only consulted for X-Wing. */
  readonly kem?: HybridKem;
}

/**
 * A fresh keypair: X25519 by default, X-Wing when asked. The private half is
 * 32 random bytes either way — a scalar, or the seed X-Wing expands.
 *
 * A fresh seed, always: an X25519 private half reused as an X-Wing seed is
 * revealed by whoever breaks the X25519 public half it already has.
 */
export async function generateKeyPair(options: KeyOptions = {}): Promise<GroupKeyPair> {
  const algorithm = requestedAlgorithm(options.algorithm);
  if (algorithm === SEAL_ALGORITHM) return generateX25519KeyPair();
  const privateKey = asPrivateKey(randomBytes(X25519_PRIVATE_KEY_BYTES));
  return { privateKey, publicKey: await derivePublicKey(privateKey, options) };
}

/**
 * Recover the public half of a private one: `X25519(priv, basepoint)` by
 * default, the 1216-byte X-Wing key the seed expands to when asked.
 *
 * Needed because `open` must reconstruct the HKDF salt `encapsulation || group_pub`
 * and a caller may hold only the unwrapped private half.
 *
 * @throws {HybridKemUnavailableError} for X-Wing on a runtime without it and no `kem`.
 */
export async function derivePublicKey(
  privateKey: PrivateKey,
  options: KeyOptions = {},
): Promise<PublicKey> {
  if (requestedAlgorithm(options.algorithm) === SEAL_ALGORITHM) {
    return asPublicKey(await publicKeyOf(await importPrivateKey(privateKey)));
  }
  return asPublicKey(await kemPublicKey(options.kem ?? webCryptoHybridKem, privateKey));
}

/**
 * `AAD(a, b, ...) = u32be(len(utf8(a))) || utf8(a) || u32be(len(utf8(b))) || utf8(b) || ...`
 *
 * The length prefix is not decoration. Plain concatenation makes
 * `("conn", "1password")` and `("conn1", "password")` produce identical
 * associated data, so an envelope sealed for one opens under the other — and
 * that stops being merely theoretical the moment a field name is tenant-chosen.
 *
 * Components are never canonicalised, trimmed or lower-cased: what is bound is
 * the exact byte string the caller passed, so a mismatch fails rather than
 * being silently repaired.
 */
function associatedData(...components: readonly (string | Uint8Array)[]): AssociatedData {
  const encoded = components.map((c) => (typeof c === "string" ? utf8Encode(c) : c));
  let total = 0;
  for (const component of encoded) {
    total += AAD_LENGTH_PREFIX_BYTES + component.length;
  }
  const joined = new Uint8Array(total);
  const lengths = new DataView(joined.buffer);
  let offset = 0;
  for (const component of encoded) {
    lengths.setUint32(offset, component.length, false);
    offset += AAD_LENGTH_PREFIX_BYTES;
    joined.set(component, offset);
    offset += component.length;
  }
  return joined;
}

/**
 * Build the associated data for a credential field: `AAD(connection_uuid, field_name)`.
 *
 * An envelope copied from one connection's row to another's, or from `password`
 * into `api_key`, fails to open.
 *
 * **The raw sixteen UUID bytes, never a rendered id.** Until v2 this bound the
 * display string, which meant the shard prefix in front of the UUID was part of
 * every envelope's associated data — so four bytes of bundle header decided
 * whether any field could be opened. Binding the bytes binds the identity
 * itself, and a `Uint8Array` parameter makes handing over a display string a
 * compile error rather than a silent re-binding.
 */
export function fieldAssociatedData(connectionUuid: Uint8Array, fieldName: string): AssociatedData {
  if (connectionUuid.byteLength !== CONNECTION_UUID_BYTES) {
    throw new VaultError(
      `a connection id is ${CONNECTION_UUID_BYTES} raw UUID bytes, received ${connectionUuid.byteLength}`,
    );
  }
  return associatedData(connectionUuid, fieldName);
}

/** Build the associated data for a bucket entry: `AAD(group_id, key_id)`. */
export function bucketAssociatedData(groupId: string, keyId: string): AssociatedData {
  return associatedData(groupId, keyId);
}

/**
 * Build the associated data for a group's recovery entry:
 * `AAD(group_id, "recovery", k1_public)` (`adr/0035`).
 *
 * Binding K1's public half ties the entry to one generation, so an entry from
 * before a rotation cannot be presented as the current one; binding the group
 * id stops it being moved to another group.
 */
export function recoveryAssociatedData(groupId: string, k1PublicKey: PublicKey): AssociatedData {
  publicKeyAlgorithm(k1PublicKey, "a K1 public key");
  return associatedData(groupId, "recovery", k1PublicKey);
}

/** What `seal` may be told beyond the recipient. */
export interface SealOptions {
  /** The X-Wing KEM, for a 1216-byte recipient. Default `webCryptoHybridKem`. */
  readonly kem?: HybridKem;
}

/**
 * Seal a value to a key group's public half.
 *
 * **Needs no secret.** That is what lets the control plane and the credential
 * broker store what they cannot read.
 *
 * The recipient's length picks the algorithm: 32 bytes seals X25519, 1216
 * bytes seals X-Wing. There is no other way to ask for either.
 *
 * @param plaintext the value.
 * @param recipientPublicKey K1's public half, 32 or 1216 raw bytes.
 * @param aad identity binding — build it with `fieldAssociatedData`.
 * @param options `kem`, for X-Wing where Web Crypto has none.
 * @throws {HybridKemUnavailableError} sealing X-Wing on a runtime without it and no `kem`.
 */
export async function seal(
  plaintext: Uint8Array,
  recipientPublicKey: PublicKey,
  aad: AssociatedData,
  options: SealOptions = {},
): Promise<SealedEnvelope> {
  const algorithm = publicKeyAlgorithm(recipientPublicKey, "a recipient public key");
  let encapsulation: Uint8Array;
  let contentKey: CryptoKey;
  if (algorithm === SEAL_ALGORITHM) {
    const recipient = await importPublicKey(recipientPublicKey);
    const ephemeralPrivate = await importPrivateKey(randomBytes(X25519_KEY_BYTES));
    encapsulation = await publicKeyOf(ephemeralPrivate);
    contentKey = await deriveContentKey(
      await x25519SharedSecret(ephemeralPrivate, recipient),
      encapsulation,
      recipientPublicKey,
      HKDF_INFO_ENVELOPE,
    );
  } else {
    const kem = options.kem ?? webCryptoHybridKem;
    const { sharedSecret, ciphertext } = await kemEncapsulate(kem, recipientPublicKey);
    encapsulation = ciphertext;
    contentKey = await deriveContentKey(
      asBufferSource(sharedSecret),
      encapsulation,
      recipientPublicKey,
      HKDF_INFO_HYBRID_ENVELOPE,
    );
  }
  const nonce = randomBytes(NONCE_BYTES);
  const ciphertextAndTag = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: asBufferSource(aad), tagLength: TAG_BITS },
      contentKey,
      asBufferSource(plaintext),
    ),
  );
  return formatEnvelope(concatBytes(encapsulation, nonce, ciphertextAndTag), algorithm);
}

/** What `open` may be told beyond the envelope, the key and the AAD. */
export interface OpenOptions {
  /**
   * The algorithm the caller expects. A tagged envelope of another algorithm
   * is refused (a downgrade); raw payload bytes are read as this one.
   */
  readonly algorithm?: SealAlgorithm;
  /**
   * The recipient's public half, if already derived — it also states the
   * algorithm, by its length. Trusted, not verified: a wrong one is a tag failure.
   */
  readonly recipientPublicKey?: PublicKey;
  /** The X-Wing KEM. Default `webCryptoHybridKem`. */
  readonly kem?: HybridKem;
}

/**
 * Open an envelope with K1's private half.
 *
 * `protocol/vault-operations` spells this `open(envelope, k1Private, aad)`, and
 * that is the whole contract. The fourth parameter is optional: the recipient's
 * public half (as before), or `OpenOptions`. The public half is an accelerator —
 * `rotateGroup` opens every field in a group under one private half, and
 * deriving its public half once instead of once per field turns N
 * derivations into one.
 *
 * **Which algorithm.** A string envelope's tag decides. If the caller states an
 * algorithm too — as `algorithm`, or through the length of the public half —
 * and the tag disagrees, the envelope is refused rather than opened as the
 * weaker one. Raw payload bytes carry no tag, so they are read as `algorithm`,
 * else as the public half's, else as X25519 (what a bundle stored before X-Wing).
 *
 * A public half that does not match the private one produces a
 * `VaultDecryptionError` rather than a distinct complaint — the salt is simply
 * wrong, and the tag fails. That is why it stays optional and why no caller
 * should pass it speculatively.
 *
 * @param envelope the `<alg>:<base64>` string, or the raw payload bytes.
 * @param recipientPrivateKey K1's private half, 32 raw bytes.
 * @param aad the same binding the writer used — build it with
 *   `fieldAssociatedData` or `bucketAssociatedData`.
 * @param recipientPublicKeyOrOptions K1's public half, or `OpenOptions`.
 * @throws {EnvelopeFormatError} if the envelope is not `<alg>:<base64>` over a
 *   payload of at least its algorithm's overhead, if its tag is not the
 *   algorithm the caller stated, or if the options contradict each other.
 * @throws {VaultError} if a half is the wrong size.
 * @throws {HybridKemUnavailableError} for X-Wing on a runtime without it and no
 *   `kem` — never reported as a decryption failure.
 * @throws {VaultDecryptionError} on any authentication failure — wrong key,
 *   wrong group, wrong AAD and corruption are deliberately indistinguishable.
 */
export async function open(
  envelope: SealedEnvelope | string | Uint8Array,
  recipientPrivateKey: PrivateKey,
  aad: AssociatedData,
  recipientPublicKeyOrOptions?: PublicKey | OpenOptions,
): Promise<Uint8Array> {
  const options: OpenOptions =
    recipientPublicKeyOrOptions instanceof Uint8Array
      ? { recipientPublicKey: recipientPublicKeyOrOptions }
      : (recipientPublicKeyOrOptions ?? {});
  const { recipientPublicKey } = options;
  const keyAlgorithm =
    recipientPublicKey === undefined
      ? undefined
      : publicKeyAlgorithm(recipientPublicKey, "a public key");
  if (
    options.algorithm !== undefined &&
    keyAlgorithm !== undefined &&
    options.algorithm !== keyAlgorithm
  ) {
    throw new EnvelopeFormatError(
      `the stated algorithm ${options.algorithm} contradicts a ${keyAlgorithm} public key`,
    );
  }
  const stated = options.algorithm ?? keyAlgorithm;

  let parts: EnvelopeParts;
  if (envelope instanceof Uint8Array) {
    parts = parseEnvelopeBytes(envelope, stated ?? SEAL_ALGORITHM);
  } else {
    parts = parseEnvelope(envelope);
    if (stated !== undefined && parts.algorithm !== stated) {
      // The downgrade refusal: an attacker who can swap a stored envelope for a
      // weaker one must not get it opened just because the key still fits.
      throw new EnvelopeFormatError(
        `the envelope is ${parts.algorithm} but the recipient is ${stated}; refusing to open it`,
      );
    }
  }
  return parts.algorithm === SEAL_ALGORITHM
    ? openX25519(parts, recipientPrivateKey, aad, recipientPublicKey)
    : openHybrid(parts, recipientPrivateKey, aad, recipientPublicKey, options.kem);
}

async function openX25519(
  parts: EnvelopeParts,
  recipientPrivateKey: PrivateKey,
  aad: AssociatedData,
  recipientPublicKey: PublicKey | undefined,
): Promise<Uint8Array> {
  const recipientPrivate = await importPrivateKey(recipientPrivateKey);
  const recipientPublic = recipientPublicKey ?? (await publicKeyOf(recipientPrivate));
  try {
    // The ephemeral half comes from the envelope — i.e. from an attacker, on the
    // relay's refusal path. A low-order or otherwise invalid point makes the
    // import or the X25519 derivation throw a raw `OperationError`, so both live
    // inside this catch: every authentication-shaped failure leaves as one
    // `VaultDecryptionError`, or an escaping DOMException becomes the timing- and
    // status-distinguishable outcome the relay must never expose. The recipient's
    // own key is imported above and stays outside — a malformed private half is a
    // caller bug and must surface loudly as a `VaultError`, not be masked here.
    const ephemeralPublic = await importPublicKey(parts.encapsulation);
    const contentKey = await deriveContentKey(
      await x25519SharedSecret(recipientPrivate, ephemeralPublic),
      parts.encapsulation,
      recipientPublic,
      HKDF_INFO_ENVELOPE,
    );
    return await decryptParts(contentKey, parts, aad);
  } catch {
    // One error for wrong key, wrong group, wrong AAD, a bad ephemeral point and
    // flipped bits. The cause is deliberately dropped: a caller able to tell them
    // apart could build the enumeration oracle the relay must not offer.
    throw new VaultDecryptionError();
  }
}

async function openHybrid(
  parts: EnvelopeParts,
  recipientPrivateKey: PrivateKey,
  aad: AssociatedData,
  recipientPublicKey: PublicKey | undefined,
  kem: HybridKem = webCryptoHybridKem,
): Promise<Uint8Array> {
  // The caller's own seed, outside every catch: a wrong-sized one, or a runtime
  // that cannot do X-Wing at all, is loud and never a decryption failure.
  const recipientPublic = recipientPublicKey ?? (await kemPublicKey(kem, recipientPrivateKey));
  let sharedSecret: Uint8Array;
  try {
    sharedSecret = await kemDecapsulate(kem, recipientPrivateKey, parts.encapsulation);
  } catch (error) {
    // The ciphertext is the attacker's. ML-KEM rejects implicitly, but the
    // X25519 half throws on a low-order point, so whatever the port throws on
    // its bytes is a decryption failure. A `VaultError` is not about the bytes:
    // the runtime has no X-Wing, or the port broke its contract. Those stay loud.
    if (error instanceof VaultError) throw error;
    throw new VaultDecryptionError();
  }
  try {
    const contentKey = await deriveContentKey(
      asBufferSource(sharedSecret),
      parts.encapsulation,
      recipientPublic,
      HKDF_INFO_HYBRID_ENVELOPE,
    );
    return await decryptParts(contentKey, parts, aad);
  } catch {
    throw new VaultDecryptionError();
  }
}

async function decryptParts(
  contentKey: CryptoKey,
  parts: EnvelopeParts,
  aad: AssociatedData,
): Promise<Uint8Array> {
  return new Uint8Array(
    await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: asBufferSource(parts.nonce),
        additionalData: asBufferSource(aad),
        tagLength: TAG_BITS,
      },
      contentKey,
      asBufferSource(parts.ciphertextAndTag),
    ),
  );
}

/**
 * Split `<alg>:<base64>` into its parts, as views over one decoded payload.
 *
 * Every failure that leaves this function is an `EnvelopeFormatError`,
 * including the base64 decoder's own `RangeError`s. A caller handling the
 * declared taxonomy must not also have to catch whatever a helper happens to
 * throw — a stray `RangeError` reaching a shard is an unhandled rejection, not
 * a refusal.
 *
 * @throws {EnvelopeFormatError} on an unknown algorithm, bad base64, or a
 *   payload shorter than its algorithm's overhead.
 */
export function parseEnvelope(envelope: SealedEnvelope | string): EnvelopeParts {
  const separator = envelope.indexOf(":");
  if (separator < 0) {
    throw new EnvelopeFormatError('envelope is not in "<alg>:<base64>" form');
  }
  const algorithm = envelope.slice(0, separator);
  const known = SEAL_ALGORITHMS.find((candidate) => candidate === algorithm);
  if (known === undefined) {
    throw new EnvelopeFormatError(
      `unsupported envelope algorithm "${algorithm.slice(0, ALGORITHM_QUOTE_LIMIT)}"`,
    );
  }
  const encoded = envelope.slice(separator + 1);
  let payload: Uint8Array;
  try {
    payload = base64Decode(encoded);
  } catch {
    // Alphabet, length, misplaced padding and non-zero padding bits all arrive
    // here as a `RangeError`. Re-deciding them with a regex would be a second
    // definition of "standard base64" free to disagree with the decoder's, and
    // the disagreement would be exactly the case the regex admitted and the
    // decoder rejected — which is how the `RangeError` escaped in the first place.
    throw new EnvelopeFormatError("envelope payload is not standard base64");
  }
  return parseEnvelopeBytes(payload, known);
}

/**
 * Split raw payload bytes — the form a bundle stores — into the same parts.
 * The bytes carry no tag, so the algorithm is the caller's to say: the
 * group's, which a bundle records.
 */
export function parseEnvelopeBytes(
  payload: Uint8Array,
  algorithm: SealAlgorithm = SEAL_ALGORITHM,
): EnvelopeParts {
  assertEnvelopeLength(payload, algorithm);
  const nonceStart = encapsulationBytes(algorithm);
  const bodyStart = nonceStart + NONCE_BYTES;
  const encapsulation = payload.subarray(0, nonceStart);
  return {
    algorithm,
    encapsulation,
    ephemeralPublicKey: encapsulation,
    nonce: payload.subarray(nonceStart, bodyStart),
    ciphertextAndTag: payload.subarray(bodyStart),
  };
}

/** Render raw payload bytes as the `<alg>:<base64>` display form. */
export function formatEnvelope(
  payload: Uint8Array,
  algorithm: SealAlgorithm = SEAL_ALGORITHM,
): SealedEnvelope {
  assertEnvelopeLength(payload, algorithm);
  return `${algorithm}:${base64Encode(payload)}`;
}

/**
 * How many bytes larger than its plaintext an envelope of this algorithm is:
 * 60 for X25519, 1148 for X-Wing. Constant at every size, for both.
 *
 * @throws {EnvelopeFormatError} for an algorithm this library does not speak.
 */
export function envelopeOverhead(algorithm: SealAlgorithm): number {
  return encapsulationBytes(algorithm) + NONCE_BYTES + TAG_BYTES;
}

/**
 * Whether a value is one whole, well-formed envelope of any algorithm this
 * library opens. Says nothing about whether it would open.
 */
export function isSealedEnvelope(value: unknown): value is SealedEnvelope {
  if (typeof value !== "string") return false;
  try {
    parseEnvelope(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Whether text holds an envelope prefix of any known algorithm, anywhere —
 * for leak guards on logs and responses, which should not hard-code one tag
 * and miss the other.
 */
export function containsSealedEnvelope(text: string): boolean {
  return SEAL_ALGORITHMS.some((algorithm) => text.includes(`${algorithm}:`));
}

/**
 * A payload below the overhead cannot even hold its encapsulation, a nonce and
 * a tag, so it is a format error rather than a decryption failure.
 */
function assertEnvelopeLength(payload: Uint8Array, algorithm: SealAlgorithm): void {
  const overhead = envelopeOverhead(algorithm);
  if (payload.length < overhead) {
    throw new EnvelopeFormatError(
      `envelope payload is ${payload.length} bytes, below the ${overhead}-byte overhead`,
    );
  }
}
