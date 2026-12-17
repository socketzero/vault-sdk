/**
 * The hybrid KEM port: X-Wing (draft-connolly-cfrg-xwing-kem), X25519 +
 * ML-KEM-768 behind one 32-byte seed.
 *
 *     public key     1216 bytes   ML-KEM-768's 1184, then X25519's 32
 *     private key      32 bytes   the seed both halves are expanded from
 *     ciphertext     1120 bytes   ML-KEM-768's 1088, then X25519's 32
 *     shared secret    32 bytes
 *
 * A port because Web Crypto's X-Wing (`MLKEM768-X25519`, from the WICG "modern
 * algorithms" draft) is not everywhere: Node 24 has it, Node 22 and Safari do
 * not, and Cloudflare Workers need the `webcrypto_modern_algorithms`
 * compatibility flag. `webCryptoHybridKem` is the default; anywhere else a
 * caller passes its own `HybridKem` as `kem`. It is always an argument, never a
 * global and never a setter — the package's "every input is an argument" rule.
 *
 * There is no fallback to X25519, ever: a runtime without X-Wing gets a
 * `HybridKemUnavailableError`, never an envelope weaker than the one asked for.
 */

import {
  HybridKemUnavailableError,
  VaultError,
  X25519_PRIVATE_KEY_BYTES,
  XWING_PUBLIC_KEY_BYTES,
} from "./types.js";

/** Web Crypto's name for X-Wing. */
export const XWING_WEB_CRYPTO_ALGORITHM = "MLKEM768-X25519";
/** An X-Wing decapsulation key is its seed. */
export const XWING_SEED_BYTES = X25519_PRIVATE_KEY_BYTES;
/** An X-Wing ciphertext: ML-KEM-768's 1088 bytes, then X25519's ephemeral 32. */
export const XWING_CIPHERTEXT_BYTES = 1120;
/** The combined shared secret, SHA3-256 of both halves' secrets and context. */
export const XWING_SHARED_SECRET_BYTES = 32;

/** One encapsulation: the secret to derive from and the bytes that carry it. */
export interface HybridKemEncapsulation {
  /** 32 bytes. */
  readonly sharedSecret: Uint8Array;
  /** 1120 bytes. */
  readonly ciphertext: Uint8Array;
}

/**
 * X-Wing, as the envelope needs it. Byte lengths are checked by the caller of
 * the port, so a wrong-sized return is a loud `VaultError`, not a bad envelope.
 *
 * Every method must resolve to arrays of its own that nothing writes to again.
 * The SDK copies them when the promise settles, but a port that overwrites a
 * shared buffer before then (a wasm KEM under concurrent calls) cannot be
 * defended against and seals envelopes nobody can open.
 */
export interface HybridKem {
  /** The 1216-byte public key a 32-byte seed expands to. */
  derivePublicKey(seed: Uint8Array): Promise<Uint8Array>;
  /** A fresh encapsulation to a 1216-byte public key. */
  encapsulate(publicKey: Uint8Array): Promise<HybridKemEncapsulation>;
  /** The shared secret a 1120-byte ciphertext carries under a 32-byte seed. */
  decapsulate(seed: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array>;
}

/** Rebind a view for Web Crypto, copying only a `SharedArrayBuffer`. */
function asBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return bytes.buffer instanceof ArrayBuffer
    ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    : Uint8Array.from(bytes);
}

/** The runtime's `subtle`, or the error that says it cannot do X-Wing. */
function kemSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto.subtle;
  // The three methods arrived together; one stands for all of them.
  if (typeof subtle.encapsulateBits !== "function") {
    throw new HybridKemUnavailableError();
  }
  return subtle;
}

/**
 * Import an X-Wing key. Methods present but the algorithm unknown (Node 25,
 * Workers without the flag) is still "unavailable", not a key problem.
 */
async function importXWingKey(
  subtle: SubtleCrypto,
  format: "raw-seed" | "raw-public",
  bytes: Uint8Array,
  usage: "decapsulateBits" | "encapsulateBits",
): Promise<CryptoKey> {
  try {
    return await subtle.importKey(
      format,
      asBufferSource(bytes),
      XWING_WEB_CRYPTO_ALGORITHM,
      false,
      [usage],
    );
  } catch (error) {
    if (error instanceof DOMException && error.name === "NotSupportedError") {
      throw new HybridKemUnavailableError({ cause: error });
    }
    throw error;
  }
}

/**
 * X-Wing through the runtime's own Web Crypto (`MLKEM768-X25519`).
 *
 * @throws {HybridKemUnavailableError} from every method on a runtime without it.
 */
export const webCryptoHybridKem: HybridKem = {
  async derivePublicKey(seed) {
    const subtle = kemSubtle();
    const privateKey = await importXWingKey(subtle, "raw-seed", seed, "decapsulateBits");
    const publicKey = await subtle.getPublicKey(privateKey, ["encapsulateBits"]);
    return new Uint8Array(await subtle.exportKey("raw-public", publicKey));
  },
  async encapsulate(publicKey) {
    const subtle = kemSubtle();
    const key = await importXWingKey(subtle, "raw-public", publicKey, "encapsulateBits");
    const { sharedKey, ciphertext } = await subtle.encapsulateBits(XWING_WEB_CRYPTO_ALGORITHM, key);
    return { sharedSecret: new Uint8Array(sharedKey), ciphertext: new Uint8Array(ciphertext) };
  },
  async decapsulate(seed, ciphertext) {
    const subtle = kemSubtle();
    const key = await importXWingKey(subtle, "raw-seed", seed, "decapsulateBits");
    return new Uint8Array(
      await subtle.decapsulateBits(XWING_WEB_CRYPTO_ALGORITHM, key, asBufferSource(ciphertext)),
    );
  },
};

// ---------------------------------------------------------------------------
// Checked calls: what every caller of a port goes through
// ---------------------------------------------------------------------------

/*
 * A port is caller-supplied code. One that returns the wrong number of bytes
 * would otherwise produce an envelope nobody can open, or an HKDF over a
 * truncated secret, with no error anywhere. These make it loud at the boundary.
 * What a port returns is copied: one that hands out views of a buffer it reuses
 * would otherwise change a ciphertext or public key the SDK still holds.
 */

function requireLength(bytes: Uint8Array, expected: number, what: string): Uint8Array {
  if (bytes.length !== expected) {
    throw new VaultError(`${what} must be ${expected} bytes, received ${bytes.length}`);
  }
  return bytes;
}

/** `requireLength` on a port's output, returning a copy the port cannot touch. */
function ownCopy(bytes: Uint8Array, expected: number, what: string): Uint8Array {
  return new Uint8Array(requireLength(bytes, expected, what));
}

/** `kem.derivePublicKey`, lengths checked both ways. */
export async function kemPublicKey(kem: HybridKem, seed: Uint8Array): Promise<Uint8Array> {
  requireLength(seed, XWING_SEED_BYTES, "an X-Wing seed");
  return ownCopy(
    await kem.derivePublicKey(seed),
    XWING_PUBLIC_KEY_BYTES,
    "the KEM's X-Wing public key",
  );
}

/** `kem.encapsulate`, lengths checked both ways. */
export async function kemEncapsulate(
  kem: HybridKem,
  publicKey: Uint8Array,
): Promise<HybridKemEncapsulation> {
  requireLength(publicKey, XWING_PUBLIC_KEY_BYTES, "an X-Wing public key");
  const { sharedSecret, ciphertext } = await kem.encapsulate(publicKey);
  return {
    sharedSecret: ownCopy(
      sharedSecret,
      XWING_SHARED_SECRET_BYTES,
      "the KEM's X-Wing shared secret",
    ),
    ciphertext: ownCopy(ciphertext, XWING_CIPHERTEXT_BYTES, "the KEM's X-Wing ciphertext"),
  };
}

/**
 * `kem.decapsulate`, lengths checked both ways. Whatever the port throws is
 * passed on: `open` decides which failures are authentication failures.
 */
export async function kemDecapsulate(
  kem: HybridKem,
  seed: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  requireLength(seed, XWING_SEED_BYTES, "an X-Wing seed");
  requireLength(ciphertext, XWING_CIPHERTEXT_BYTES, "an X-Wing ciphertext");
  return ownCopy(
    await kem.decapsulate(seed, ciphertext),
    XWING_SHARED_SECRET_BYTES,
    "the KEM's X-Wing shared secret",
  );
}
