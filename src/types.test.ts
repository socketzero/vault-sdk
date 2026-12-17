import { describe, expect, test } from "vitest";
import {
  API_KEY_MATERIAL_BYTES,
  type ApiKeyBytes,
  ApiKeyFormatError,
  type ApiKeyMaterial,
  asApiKeyBytes,
  asPrivateKey,
  asPublicKey,
  BundleCapacityError,
  BundleFormatError,
  EnvelopeFormatError,
  FieldState,
  type GroupRotation,
  HYBRID_SEAL_ALGORITHM,
  HybridKemUnavailableError,
  type ParsedApiKey,
  type PrivateKey,
  type PublicKey,
  requireApiKey,
  SEAL_ALGORITHM,
  SEAL_ALGORITHMS,
  type SealAlgorithm,
  type SealedEnvelope,
  sealAlgorithmOf,
  UnsupportedBundleVersionError,
  VaultDecryptionError,
  VaultError,
  X25519_PRIVATE_KEY_BYTES,
  X25519_PUBLIC_KEY_BYTES,
  XWING_PUBLIC_KEY_BYTES,
} from "./types.js";

/**
 * A compile-time assertion, spelled as a value so it is both checked by `tsc`
 * and reachable from a test. `assertTrue<false>(...)` does not compile.
 */
const assertTrue = <T extends true>(value: T): T => value;
/** True only when `T` is assignable to `U`. */
type Assignable<T, U> = [T] extends [U] ? true : false;
/** True only when `T` is NOT assignable to `U` — the shape most of these want. */
type NotAssignable<T, U> = Assignable<T, U> extends false ? true : false;

describe("the brands are nominal", () => {
  // These are the substitutions that produce an envelope nobody can ever open.
  // If either half ever becomes assignable to the other, this file stops
  // compiling — which is the whole reason the brands exist.
  test("no key role is assignable to another, and none is forgeable", () => {
    expect(assertTrue<NotAssignable<PrivateKey, PublicKey>>(true)).toBe(true);
    expect(assertTrue<NotAssignable<PublicKey, PrivateKey>>(true)).toBe(true);
    expect(assertTrue<NotAssignable<ApiKeyBytes, PrivateKey>>(true)).toBe(true);
    expect(assertTrue<NotAssignable<PrivateKey, ApiKeyBytes>>(true)).toBe(true);
    // A plain array cannot be branded by structural typing, only by a constructor.
    expect(assertTrue<NotAssignable<Uint8Array, PublicKey>>(true)).toBe(true);
  });

  test("a brand narrows without stopping a key reaching Web Crypto", () => {
    expect(assertTrue<Assignable<PublicKey, Uint8Array>>(true)).toBe(true);
    expect(assertTrue<Assignable<PrivateKey, Uint8Array>>(true)).toBe(true);
    // The parse result carries branded material, so `parsed.bytes` needs no cast.
    expect(assertTrue<Assignable<ApiKeyMaterial["bytes"], ApiKeyBytes>>(true)).toBe(true);
  });

  test("rotation lands as one object: no member of the result is optional", () => {
    expect(
      assertTrue<
        Assignable<
          GroupRotation,
          Required<Pick<GroupRotation, "publicKey" | "privateKey" | "fields" | "bucket">>
        >
      >(true),
    ).toBe(true);
  });
});

describe("key brands", () => {
  test("a correctly sized array brands as any of the three roles", () => {
    const bytes = new Uint8Array(32);

    expect(asPublicKey(bytes)).toBe(bytes);
    expect(asPrivateKey(bytes)).toBe(bytes);
    expect(asApiKeyBytes(bytes)).toBe(bytes);
  });

  test("branding does not copy, because a bundle view must not be copied", () => {
    const buffer = new Uint8Array(64);
    const view = buffer.subarray(8, 40);

    const key = asPublicKey(view);
    key[0] = 7;

    expect(buffer[8]).toBe(7);
  });

  test.each([
    ["asPrivateKey", asPrivateKey, X25519_PRIVATE_KEY_BYTES],
    ["asApiKeyBytes", asApiKeyBytes, API_KEY_MATERIAL_BYTES],
  ] as const)("%s refuses the wrong length", (_name, brand, expected) => {
    expect(() => brand(new Uint8Array(expected - 1))).toThrow(RangeError);
    expect(() => brand(new Uint8Array(expected + 1))).toThrow(
      new RegExp(`${expected} bytes, got ${expected + 1}`),
    );
    expect(() => brand(new Uint8Array(0))).toThrow(RangeError);
  });
});

describe("public halves name their algorithm by length", () => {
  test("asPublicKey takes an X25519 point or an X-Wing encapsulation key, and nothing else", () => {
    const x25519 = new Uint8Array(X25519_PUBLIC_KEY_BYTES);
    const xwing = new Uint8Array(XWING_PUBLIC_KEY_BYTES);

    expect(asPublicKey(x25519)).toBe(x25519);
    expect(asPublicKey(xwing)).toBe(xwing);
    for (const length of [0, 31, 33, 64, 1184, 1215, 1217]) {
      expect(() => asPublicKey(new Uint8Array(length))).toThrow(RangeError);
    }
    expect(() => asPublicKey(new Uint8Array(33))).toThrow(
      "a public half is 32 (X25519) or 1216 (X-Wing) bytes, got 33",
    );
  });

  test("sealAlgorithmOf reads the algorithm off the length", () => {
    expect(sealAlgorithmOf(asPublicKey(new Uint8Array(32)))).toBe(SEAL_ALGORITHM);
    expect(sealAlgorithmOf(asPublicKey(new Uint8Array(1216)))).toBe(HYBRID_SEAL_ALGORITHM);
  });

  test("sealAlgorithmOf refuses an unbranded half of another length", () => {
    // A JavaScript caller has no compiler to stop it handing over raw bytes.
    const raw = new Uint8Array(48) as unknown as PublicKey;

    expect(() => sealAlgorithmOf(raw)).toThrow(RangeError);
  });

  test("the envelope type accepts both tags and no other", () => {
    const x: SealedEnvelope = "x25519-hkdf-aesgcm:AAAA";
    const h: SealedEnvelope = "xwing-hkdf-aesgcm:AAAA";
    // @ts-expect-error an unknown tag is not an envelope
    const bad: SealedEnvelope = "rsa-oaep:AAAA";

    expect([x, h, bad]).toHaveLength(3);
    expect(assertTrue<Assignable<"xwing-hkdf-aesgcm", SealAlgorithm>>(true)).toBe(true);
  });
});

describe("requireApiKey", () => {
  const material: ApiKeyMaterial = {
    environment: "live",
    bytes: asApiKeyBytes(new Uint8Array(API_KEY_MATERIAL_BYTES)),
    display: "sk0_live_body_check",
  };

  test("returns the material of a successful parse", () => {
    const parsed: ParsedApiKey = { ok: true, ...material };

    expect(requireApiKey(parsed)).toEqual({ ok: true, ...material });
  });

  test("throws the format error a failed parse describes", () => {
    const parsed: ParsedApiKey = {
      ok: false,
      reason: "checksum-mismatch",
      message: "checksum does not match",
    };

    expect(() => requireApiKey(parsed)).toThrow(ApiKeyFormatError);
    try {
      requireApiKey(parsed);
      expect.unreachable("requireApiKey must throw on a failed parse");
    } catch (error) {
      expect(error).toBeInstanceOf(ApiKeyFormatError);
      const formatError = error as ApiKeyFormatError;
      expect(formatError.reason).toBe("checksum-mismatch");
      expect(formatError.message).toBe("checksum does not match");
      expect(formatError.name).toBe("ApiKeyFormatError");
    }
  });
});

describe("constants", () => {
  test("the algorithm label and the field states are the catalog's", () => {
    expect(SEAL_ALGORITHM).toBe("x25519-hkdf-aesgcm");
    expect(HYBRID_SEAL_ALGORITHM).toBe("xwing-hkdf-aesgcm");
    expect(SEAL_ALGORITHMS).toEqual(["x25519-hkdf-aesgcm", "xwing-hkdf-aesgcm"]);
    expect(XWING_PUBLIC_KEY_BYTES).toBe(1216);
    expect(FieldState.Sealed).toBe(0);
    expect(FieldState.Open).toBe(1);
    expect(X25519_PUBLIC_KEY_BYTES).toBe(32);
    expect(X25519_PRIVATE_KEY_BYTES).toBe(32);
    expect(API_KEY_MATERIAL_BYTES).toBe(32);
  });
});

describe("errors", () => {
  test("every error is a VaultError and names itself", () => {
    const cases = [
      [new VaultError("base"), "VaultError", "base"],
      [new ApiKeyFormatError("empty", "empty"), "ApiKeyFormatError", "empty"],
      [new EnvelopeFormatError("bad base64"), "EnvelopeFormatError", "bad base64"],
      [new BundleFormatError("truncated"), "BundleFormatError", "truncated"],
      [new BundleCapacityError("too many"), "BundleCapacityError", "too many"],
    ] as const;

    for (const [error, name, message] of cases) {
      expect(error).toBeInstanceOf(VaultError);
      expect(error).toBeInstanceOf(Error);
      expect(error.name).toBe(name);
      expect(error.message).toBe(message);
    }
  });

  test("a cause survives the base constructor", () => {
    const cause = new Error("underlying");

    expect(new VaultError("wrapped", { cause }).cause).toBe(cause);
    expect(new VaultError("bare").cause).toBeUndefined();
  });

  test("decryption failure says nothing a caller could enumerate with", () => {
    expect(new VaultDecryptionError().message).toBe("decryption failed");
    expect(new VaultDecryptionError("still nothing").message).toBe("still nothing");
    expect(new VaultDecryptionError().name).toBe("VaultDecryptionError");
  });

  test("a runtime without X-Wing says how to supply one", () => {
    const error = new HybridKemUnavailableError();

    expect(error).toBeInstanceOf(VaultError);
    expect(error.name).toBe("HybridKemUnavailableError");
    expect(error.message).toMatch(/MLKEM768-X25519/);
    expect(error.message).toMatch(/`kem`/);
    expect(new HybridKemUnavailableError({ cause: 1 }).cause).toBe(1);
  });

  test("an unsupported version reports both numbers", () => {
    const error = new UnsupportedBundleVersionError(4, 1);

    expect(error.found).toBe(4);
    expect(error.supported).toBe(1);
    expect(error.message).toBe("bundle version 4 is not supported; this reader implements 1");
    expect(error.name).toBe("UnsupportedBundleVersionError");
    expect(error.supportedVersions).toEqual([1]);
  });

  test("an unsupported version lists every version the reader implements", () => {
    const error = new UnsupportedBundleVersionError(3, 2, [1, 2]);

    expect(error.found).toBe(3);
    expect(error.supported).toBe(2);
    expect(error.supportedVersions).toEqual([1, 2]);
    expect(error.message).toBe("bundle version 3 is not supported; this reader implements 1, 2");
  });
});
