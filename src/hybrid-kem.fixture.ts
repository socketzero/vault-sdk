/**
 * X-Wing from somewhere other than Web Crypto, for tests only.
 *
 * `@noble/post-quantum` is a devDependency pinned to 0.7.1 and never imported by
 * shipped code (`contracts.test.ts` checks). It plays two parts:
 *
 * - an independent implementation, to check Web Crypto and the official
 *   vectors against, and to compute the golden envelope without `envelope.ts`;
 * - the injected `HybridKem`, so the hybrid paths run on Node 22 and on any
 *   runtime whose Web Crypto lacks `MLKEM768-X25519`.
 *
 * `nobleSubtle` goes one level down: a `SubtleCrypto` whose X-Wing calls are
 * noble's, so the default Web Crypto adapter is exercised on every runtime.
 */

import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import type { HybridKem } from "./hybrid-kem.js";

/** Web Crypto's name for X-Wing. */
const XWING = "MLKEM768-X25519";

/** The noble X-Wing, behind the SDK's port. */
export const nobleHybridKem: HybridKem = {
  async derivePublicKey(seed) {
    return ml_kem768_x25519.getPublicKey(seed);
  },
  async encapsulate(publicKey) {
    const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey);
    return { ciphertext: cipherText, sharedSecret };
  },
  async decapsulate(seed, ciphertext) {
    return ml_kem768_x25519.decapsulate(ciphertext, seed);
  },
};

/**
 * noble's X-Wing, writing public keys and encapsulations into one buffer and
 * returning views of it, as a wasm-backed KEM typically does: each call
 * overwrites what the previous one returned. Decapsulation stays fresh, because
 * a shared secret overwritten before the SDK even resumes cannot be defended
 * against; the port contract forbids that.
 */
export function reusingHybridKem(): HybridKem {
  const scratch = new Uint8Array(1216 + 1120 + 32);
  return {
    async derivePublicKey(seed) {
      scratch.set(ml_kem768_x25519.getPublicKey(seed));
      return scratch.subarray(0, 1216);
    },
    async encapsulate(publicKey) {
      const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey);
      scratch.set(cipherText);
      scratch.set(sharedSecret, 1120);
      return { ciphertext: scratch.subarray(0, 1120), sharedSecret: scratch.subarray(1120, 1152) };
    },
    async decapsulate(seed, ciphertext) {
      return ml_kem768_x25519.decapsulate(ciphertext, seed);
    },
  };
}

/** Derandomised X-Wing encapsulation, which Web Crypto does not offer. */
export function nobleEncapsulateDerand(
  publicKey: Uint8Array,
  eseed: Uint8Array,
): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey, eseed);
  return { ciphertext: cipherText, sharedSecret };
}

/** Whether this runtime's own Web Crypto does X-Wing. */
export async function nativeXWingAvailable(): Promise<boolean> {
  const subtle = globalThis.crypto.subtle;
  if (typeof subtle.encapsulateBits !== "function") return false;
  try {
    await subtle.importKey("raw-seed", new Uint8Array(32), XWING, false, ["decapsulateBits"]);
    return true;
  } catch {
    return false;
  }
}

/** Where the stub records what it was asked, for assertions on call shape. */
export interface StubCall {
  readonly method: string;
  readonly args: readonly unknown[];
}

/** A stand-in key: the bytes and what they are. */
interface StubKey {
  readonly kind: "seed" | "public";
  readonly bytes: Uint8Array;
}

function named(algorithm: unknown): string {
  return typeof algorithm === "string"
    ? algorithm
    : String((algorithm as { name?: unknown } | null)?.name);
}

function notSupported(): DOMException {
  return new DOMException("Unrecognized algorithm name", "NotSupportedError");
}

/**
 * A `crypto` whose `subtle` does X-Wing with noble and everything else with the
 * real Web Crypto. Install it with `vi.stubGlobal("crypto", nobleCrypto())`.
 *
 * `xwing: false` makes the X-Wing import refuse with `NotSupportedError`, the
 * way Node 25 and Workers without the compatibility flag do.
 */
export function nobleCrypto(options: { xwing?: boolean; calls?: StubCall[] } = {}): Crypto {
  const real = globalThis.crypto;
  const keys = new WeakMap<object, StubKey>();
  const xwing = options.xwing ?? true;
  const record = (method: string, args: readonly unknown[]): void => {
    options.calls?.push({ method, args });
  };
  const key = (kind: StubKey["kind"], bytes: Uint8Array): object => {
    const handle = { type: kind === "seed" ? "private" : "public" };
    keys.set(handle, { kind, bytes: Uint8Array.from(bytes) });
    return handle;
  };
  const stubKey = (handle: unknown): StubKey => {
    const found = typeof handle === "object" && handle !== null ? keys.get(handle) : undefined;
    if (found === undefined) throw new DOMException("not a stub key", "InvalidAccessError");
    return found;
  };
  const view = (data: unknown): Uint8Array =>
    data instanceof Uint8Array ? data : new Uint8Array(data as ArrayBuffer);

  const subtle = new Proxy(real.subtle, {
    get(target, property) {
      switch (property) {
        case "importKey":
          return async (format: string, data: unknown, algorithm: unknown, ...rest: unknown[]) => {
            if (named(algorithm) !== XWING) {
              return Reflect.apply(target.importKey, target, [format, data, algorithm, ...rest]);
            }
            record("importKey", [format, algorithm, ...rest]);
            if (!xwing) throw notSupported();
            const bytes = view(data);
            if (format === "raw-seed" && bytes.length === 32) return key("seed", bytes);
            if (format === "raw-public" && bytes.length === 1216) return key("public", bytes);
            throw new DOMException("Invalid keyData", "DataError");
          };
        case "getPublicKey":
          return async (handle: unknown, usages: unknown) => {
            record("getPublicKey", [usages]);
            return key("public", ml_kem768_x25519.getPublicKey(stubKey(handle).bytes));
          };
        case "exportKey":
          return async (format: string, handle: unknown) => {
            const found = keys.get(handle as object);
            if (found === undefined)
              return Reflect.apply(target.exportKey, target, [format, handle]);
            record("exportKey", [format]);
            return Uint8Array.from(found.bytes).buffer;
          };
        case "encapsulateBits":
          return async (algorithm: unknown, handle: unknown) => {
            record("encapsulateBits", [named(algorithm)]);
            const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(
              stubKey(handle).bytes,
            );
            return {
              ciphertext: Uint8Array.from(cipherText).buffer,
              sharedKey: Uint8Array.from(sharedSecret).buffer,
            };
          };
        case "decapsulateBits":
          return async (algorithm: unknown, handle: unknown, ciphertext: unknown) => {
            record("decapsulateBits", [named(algorithm)]);
            const shared = ml_kem768_x25519.decapsulate(view(ciphertext), stubKey(handle).bytes);
            return Uint8Array.from(shared).buffer;
          };
        default: {
          const value: unknown = Reflect.get(target, property, target);
          return typeof value === "function" ? value.bind(target) : value;
        }
      }
    },
  });

  return {
    subtle,
    getRandomValues: real.getRandomValues.bind(real),
    randomUUID: real.randomUUID.bind(real),
  } as Crypto;
}

/** A `crypto` whose `subtle` has no X-Wing methods at all, as on Node 22 or Safari. */
export function cryptoWithoutKemMethods(): Crypto {
  const real = globalThis.crypto;
  const subtle = new Proxy(real.subtle, {
    get(target, property) {
      if (
        property === "encapsulateBits" ||
        property === "decapsulateBits" ||
        property === "getPublicKey"
      ) {
        return undefined;
      }
      const value: unknown = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return {
    subtle,
    getRandomValues: real.getRandomValues.bind(real),
    randomUUID: real.randomUUID.bind(real),
  } as Crypto;
}
