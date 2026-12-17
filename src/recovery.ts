/**
 * The group's recovery entry (`adr/0035-recovery-phrase-is-a-group-recovery-key`).
 *
 * A group MAY have a second keypair, K0, whose private half is what the 24-word
 * phrase encodes. Every K1 generation is sealed to K0's public half once:
 *
 *     entry = seal(k1_priv, k0_pub, aad=AAD(group_id, "recovery", k1_pub))
 *
 * Sealing needs only K0's public half, so a rotation writes a fresh entry
 * without anybody producing the phrase. The entry is not a bucket entry: it
 * is not an API key, does not count towards the bucket's minimum, and is never
 * published to the edge.
 *
 * **K0 must be at least as strong as K1.** A hybrid K1 sealed to an X25519 K0
 * is refused: breaking K0's X25519 half would reveal K1, and the hybrid would
 * buy nothing. An X25519 K1 sealed to a hybrid K0 is fine.
 */

import { timingSafeEqual } from "./encoding.js";
import {
  derivePublicKey,
  open,
  recoveryAssociatedData,
  requestedAlgorithm,
  seal,
} from "./envelope.js";
import type { HybridKem } from "./hybrid-kem.js";
import {
  asPrivateKey,
  HYBRID_SEAL_ALGORITHM,
  type PrivateKey,
  type PublicKey,
  SEAL_ALGORITHM,
  type SealAlgorithm,
  type SealedEnvelope,
  sealAlgorithmOf,
  VaultDecryptionError,
  VaultError,
  X25519_PRIVATE_KEY_BYTES,
} from "./types.js";

export interface SealRecoveryOptions {
  /**
   * K1's algorithm. Required: both private halves are 32 bytes, so the library
   * cannot tell an X-Wing seed from an X25519 key, and assuming X25519 would
   * seal a hybrid K1 to an X25519 K0. K0's algorithm comes from its public half.
   */
  readonly algorithm: SealAlgorithm;
  /** The X-Wing KEM. Default `webCryptoHybridKem`. */
  readonly kem?: HybridKem;
}

export interface OpenRecoveryOptions {
  /** K0's algorithm, for an entry given as raw bytes; a tagged entry states its own. */
  readonly algorithm?: SealAlgorithm;
  /** The X-Wing KEM. Default `webCryptoHybridKem`. */
  readonly kem?: HybridKem;
}

/**
 * Refuse a hybrid K1 under an X25519 K0, before anything is sealed.
 *
 * @throws {VaultError} naming both algorithms.
 */
export function assertRecoveryKeyHoldsK1(
  k1Algorithm: SealAlgorithm,
  recoveryPublicKey: PublicKey,
): void {
  if (
    k1Algorithm === HYBRID_SEAL_ALGORITHM &&
    sealAlgorithmOf(recoveryPublicKey) === SEAL_ALGORITHM
  ) {
    throw new VaultError(
      `a ${HYBRID_SEAL_ALGORITHM} K1 cannot be sealed to a ${SEAL_ALGORITHM} recovery key: ` +
        "breaking the recovery key would reveal K1; give the group a hybrid recovery key",
    );
  }
}

/**
 * Seal K1's private half to K0's public half.
 *
 * @param k1PrivateKey the generation's private half.
 * @param recoveryPublicKey K0's public half; its length says K0's algorithm.
 * @param groupId the group the entry belongs to.
 * @param options K1's `algorithm`, which has no default, and the `kem`.
 * @throws {VaultError} when K1's algorithm is not named, and for a hybrid K1
 *   and an X25519 K0 — both before anything is derived or sealed.
 */
export async function sealRecovery(
  k1PrivateKey: PrivateKey,
  recoveryPublicKey: PublicKey,
  groupId: string,
  options: SealRecoveryOptions,
): Promise<SealedEnvelope> {
  // Checked at run time as well: a JavaScript caller, or one written against
  // 0.6.0, passes no options at all.
  if (options?.algorithm === undefined) {
    throw new VaultError(
      "name K1's algorithm: a private half is 32 bytes either way, " +
        `so pass { algorithm } (${SEAL_ALGORITHM} or ${HYBRID_SEAL_ALGORITHM})`,
    );
  }
  const algorithm = requestedAlgorithm(options.algorithm);
  assertRecoveryKeyHoldsK1(algorithm, recoveryPublicKey);
  const kem = options.kem === undefined ? {} : { kem: options.kem };
  const k1PublicKey = await derivePublicKey(k1PrivateKey, { algorithm, ...kem });
  return seal(k1PrivateKey, recoveryPublicKey, recoveryAssociatedData(groupId, k1PublicKey), kem);
}

/**
 * Open a recovery entry with K0's private half, yielding K1's private half.
 *
 * @param entry the stored recovery entry.
 * @param recoveryPrivateKey K0's private half, decoded from the phrase.
 * @param groupId the group the entry belongs to.
 * @param k1PublicKey the group's current public half, which the entry is bound
 *   to; its length says K1's algorithm. K1's private half is 32 bytes either way.
 * @param options K0's `algorithm` for a raw-bytes entry, and the `kem`.
 * @throws {VaultDecryptionError} for the wrong K0, another group's entry, an
 *   entry from another generation, or corruption — indistinguishably, as for
 *   every other `open`.
 */
export async function openRecovery(
  entry: SealedEnvelope | string | Uint8Array,
  recoveryPrivateKey: PrivateKey,
  groupId: string,
  k1PublicKey: PublicKey,
  options: OpenRecoveryOptions = {},
): Promise<PrivateKey> {
  const kem = options.kem === undefined ? {} : { kem: options.kem };
  const opened = await open(
    entry,
    recoveryPrivateKey,
    recoveryAssociatedData(groupId, k1PublicKey),
    {
      ...(options.algorithm === undefined ? {} : { algorithm: options.algorithm }),
      ...kem,
    },
  );
  // The AAD already binds k1PublicKey; these catch a writer that sealed
  // something other than this generation's private half under the right binding.
  if (opened.length !== X25519_PRIVATE_KEY_BYTES) {
    throw new VaultDecryptionError();
  }
  const k1PrivateKey = asPrivateKey(opened);
  const derived = await derivePublicKey(k1PrivateKey, {
    algorithm: sealAlgorithmOf(k1PublicKey),
    ...kem,
  });
  if (!timingSafeEqual(derived, k1PublicKey)) {
    throw new VaultDecryptionError();
  }
  return k1PrivateKey;
}
