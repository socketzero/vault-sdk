import { afterEach, describe, expect, it, vi } from "vitest";
import { hexDecode, hexEncode } from "./encoding.js";
import {
  cryptoWithoutKemMethods,
  nativeXWingAvailable,
  nobleCrypto,
  nobleEncapsulateDerand,
  nobleHybridKem,
  reusingHybridKem,
  type StubCall,
} from "./hybrid-kem.fixture.js";
import {
  type HybridKem,
  kemDecapsulate,
  kemEncapsulate,
  kemPublicKey,
  webCryptoHybridKem,
  XWING_CIPHERTEXT_BYTES,
  XWING_SEED_BYTES,
  XWING_SHARED_SECRET_BYTES,
  XWING_WEB_CRYPTO_ALGORITHM,
} from "./hybrid-kem.js";
import { HybridKemUnavailableError, VaultError, XWING_PUBLIC_KEY_BYTES } from "./types.js";
import { XWING_DRAFT_REVISION, XWING_VECTORS } from "./xwing-vectors.fixture.js";

const native = await nativeXWingAvailable();
const nodeMajor = Number(process.versions.node.split(".")[0]);

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the official vectors", () => {
  it("come from the revision this suite was written against", () => {
    expect(XWING_DRAFT_REVISION).toBe("draft-connolly-cfrg-xwing-kem-11");
    expect(XWING_VECTORS).toHaveLength(3);
  });

  it.each(XWING_VECTORS)("noble reproduces vector $#", async (vector) => {
    const seed = hexDecode(vector.seed);
    expect(hexEncode(await nobleHybridKem.derivePublicKey(seed))).toBe(vector.pk);

    const { ciphertext, sharedSecret } = nobleEncapsulateDerand(
      hexDecode(vector.pk),
      hexDecode(vector.eseed),
    );
    expect(hexEncode(ciphertext)).toBe(vector.ct);
    expect(hexEncode(sharedSecret)).toBe(vector.ss);

    expect(hexEncode(await nobleHybridKem.decapsulate(seed, hexDecode(vector.ct)))).toBe(vector.ss);
  });

  it.runIf(native).each(XWING_VECTORS)("native Web Crypto reproduces vector $#", async (vector) => {
    const seed = hexDecode(vector.seed);
    expect(hexEncode(await webCryptoHybridKem.derivePublicKey(seed))).toBe(vector.pk);
    expect(hexEncode(await webCryptoHybridKem.decapsulate(seed, hexDecode(vector.ct)))).toBe(
      vector.ss,
    );
  });
});

describe("native Web Crypto X-Wing", () => {
  // Node 24 ships MLKEM768-X25519. Skipping the native tests there would make
  // the default adapter untested against a real implementation, silently.
  it("is present where it must be", () => {
    if (nodeMajor === 24 || process.env["VAULT_SDK_REQUIRE_NATIVE_XWING"] === "1") {
      expect(native).toBe(true);
    }
  });

  it.runIf(native)("interoperates with noble in both directions", async () => {
    const seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const publicKey = await webCryptoHybridKem.derivePublicKey(seed);
    expect(await nobleHybridKem.derivePublicKey(seed)).toEqual(publicKey);

    const toNoble = await webCryptoHybridKem.encapsulate(publicKey);
    expect(await nobleHybridKem.decapsulate(seed, toNoble.ciphertext)).toEqual(
      toNoble.sharedSecret,
    );
    const toNative = await nobleHybridKem.encapsulate(publicKey);
    expect(await webCryptoHybridKem.decapsulate(seed, toNative.ciphertext)).toEqual(
      toNative.sharedSecret,
    );
  });

  it.runIf(!native)("is reported as unavailable where it is missing", async () => {
    const seed = new Uint8Array(32);
    await expect(webCryptoHybridKem.derivePublicKey(seed)).rejects.toBeInstanceOf(
      HybridKemUnavailableError,
    );
    await expect(
      webCryptoHybridKem.encapsulate(new Uint8Array(XWING_PUBLIC_KEY_BYTES)),
    ).rejects.toBeInstanceOf(HybridKemUnavailableError);
    await expect(
      webCryptoHybridKem.decapsulate(seed, new Uint8Array(XWING_CIPHERTEXT_BYTES)),
    ).rejects.toBeInstanceOf(HybridKemUnavailableError);
  });
});

describe("webCryptoHybridKem over a stubbed subtle", () => {
  it("drives MLKEM768-X25519 with raw-seed, getPublicKey and raw-public", async () => {
    const calls: StubCall[] = [];
    vi.stubGlobal("crypto", nobleCrypto({ calls }));
    const vector = XWING_VECTORS[0] as (typeof XWING_VECTORS)[number];
    const seed = hexDecode(vector.seed);

    expect(hexEncode(await webCryptoHybridKem.derivePublicKey(seed))).toBe(vector.pk);
    expect(calls).toEqual([
      {
        method: "importKey",
        args: ["raw-seed", XWING_WEB_CRYPTO_ALGORITHM, false, ["decapsulateBits"]],
      },
      { method: "getPublicKey", args: [["encapsulateBits"]] },
      { method: "exportKey", args: ["raw-public"] },
    ]);
  });

  it("encapsulates to a public key and decapsulates under its seed", async () => {
    const calls: StubCall[] = [];
    vi.stubGlobal("crypto", nobleCrypto({ calls }));
    const vector = XWING_VECTORS[1] as (typeof XWING_VECTORS)[number];
    const seed = hexDecode(vector.seed);

    const { ciphertext, sharedSecret } = await webCryptoHybridKem.encapsulate(hexDecode(vector.pk));
    expect(ciphertext).toHaveLength(XWING_CIPHERTEXT_BYTES);
    expect(await webCryptoHybridKem.decapsulate(seed, ciphertext)).toEqual(sharedSecret);
    expect(hexEncode(await webCryptoHybridKem.decapsulate(seed, hexDecode(vector.ct)))).toBe(
      vector.ss,
    );
    expect(calls.map((c) => c.method)).toEqual([
      "importKey",
      "encapsulateBits",
      "importKey",
      "decapsulateBits",
      "importKey",
      "decapsulateBits",
    ]);
    expect(calls[0]?.args).toEqual([
      "raw-public",
      XWING_WEB_CRYPTO_ALGORITHM,
      false,
      ["encapsulateBits"],
    ]);
    expect(calls[1]?.args).toEqual([XWING_WEB_CRYPTO_ALGORITHM]);
  });

  it("accepts a seed in a SharedArrayBuffer, which Web Crypto would not", async () => {
    vi.stubGlobal("crypto", nobleCrypto());
    const vector = XWING_VECTORS[2] as (typeof XWING_VECTORS)[number];
    const shared = new Uint8Array(new SharedArrayBuffer(32));
    shared.set(hexDecode(vector.seed));

    expect(hexEncode(await webCryptoHybridKem.derivePublicKey(shared))).toBe(vector.pk);
  });

  it("calls a runtime without the KEM methods unavailable", async () => {
    vi.stubGlobal("crypto", cryptoWithoutKemMethods());

    await expect(webCryptoHybridKem.derivePublicKey(new Uint8Array(32))).rejects.toBeInstanceOf(
      HybridKemUnavailableError,
    );
  });

  it("calls an unrecognised algorithm unavailable, keeping the cause", async () => {
    vi.stubGlobal("crypto", nobleCrypto({ xwing: false }));

    const error = await webCryptoHybridKem
      .encapsulate(new Uint8Array(XWING_PUBLIC_KEY_BYTES))
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(HybridKemUnavailableError);
    expect((error as Error).cause).toBeInstanceOf(DOMException);
  });

  it("passes any other import failure on unchanged", async () => {
    vi.stubGlobal("crypto", nobleCrypto());

    // The stub refuses a wrong-sized key as DataError, as a real runtime does.
    const error = await webCryptoHybridKem
      .derivePublicKey(new Uint8Array(31))
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(DOMException);
    expect((error as DOMException).name).toBe("DataError");
  });
});

describe("checked port calls", () => {
  const seed = new Uint8Array(XWING_SEED_BYTES);
  const publicKey = new Uint8Array(XWING_PUBLIC_KEY_BYTES);
  const ciphertext = new Uint8Array(XWING_CIPHERTEXT_BYTES);

  function lying(overrides: Partial<HybridKem>): HybridKem {
    return { ...nobleHybridKem, ...overrides };
  }

  it("pass a well-behaved port's results through", async () => {
    const real = await kemPublicKey(nobleHybridKem, seed);
    const { sharedSecret, ciphertext: sent } = await kemEncapsulate(nobleHybridKem, real);
    expect(real).toHaveLength(XWING_PUBLIC_KEY_BYTES);
    expect(sharedSecret).toHaveLength(XWING_SHARED_SECRET_BYTES);
    expect(await kemDecapsulate(nobleHybridKem, seed, sent)).toEqual(sharedSecret);
  });

  it("refuse wrong-sized inputs before the port sees them", async () => {
    const port = lying({
      derivePublicKey: vi.fn(),
      encapsulate: vi.fn(),
      decapsulate: vi.fn(),
    });

    await expect(kemPublicKey(port, new Uint8Array(31))).rejects.toThrow(
      "an X-Wing seed must be 32 bytes, received 31",
    );
    await expect(kemEncapsulate(port, new Uint8Array(32))).rejects.toThrow(
      "an X-Wing public key must be 1216 bytes, received 32",
    );
    await expect(kemDecapsulate(port, new Uint8Array(33), ciphertext)).rejects.toThrow(VaultError);
    await expect(kemDecapsulate(port, seed, new Uint8Array(1088))).rejects.toThrow(
      "an X-Wing ciphertext must be 1120 bytes, received 1088",
    );
    expect(port.derivePublicKey).not.toHaveBeenCalled();
    expect(port.encapsulate).not.toHaveBeenCalled();
    expect(port.decapsulate).not.toHaveBeenCalled();
  });

  it("refuse a port that returns the wrong number of bytes", async () => {
    await expect(
      kemPublicKey(lying({ derivePublicKey: async () => new Uint8Array(1184) }), seed),
    ).rejects.toThrow("the KEM's X-Wing public key must be 1216 bytes, received 1184");
    await expect(
      kemEncapsulate(
        lying({
          encapsulate: async () => ({ sharedSecret: new Uint8Array(64), ciphertext }),
        }),
        publicKey,
      ),
    ).rejects.toThrow("the KEM's X-Wing shared secret must be 32 bytes, received 64");
    await expect(
      kemEncapsulate(
        lying({
          encapsulate: async () => ({
            sharedSecret: new Uint8Array(32),
            ciphertext: new Uint8Array(1088),
          }),
        }),
        publicKey,
      ),
    ).rejects.toThrow("the KEM's X-Wing ciphertext must be 1120 bytes, received 1088");
    await expect(
      kemDecapsulate(lying({ decapsulate: async () => new Uint8Array(0) }), seed, ciphertext),
    ).rejects.toThrow("the KEM's X-Wing shared secret must be 32 bytes, received 0");
  });

  it("copy what a port returns, so a port that reuses its buffer cannot change it later", async () => {
    const port = reusingHybridKem();
    const real = await kemPublicKey(port, seed);
    const kept = Uint8Array.from(real);
    const { sharedSecret, ciphertext: sent } = await kemEncapsulate(port, real);
    const keptSecret = Uint8Array.from(sharedSecret);
    const keptCiphertext = Uint8Array.from(sent);
    const opened = await kemDecapsulate(port, seed, sent);
    await kemPublicKey(port, new Uint8Array(XWING_SEED_BYTES).fill(7));

    expect(real).toEqual(kept);
    expect(sharedSecret).toEqual(keptSecret);
    expect(sent).toEqual(keptCiphertext);
    expect(opened).toEqual(keptSecret);
  });
});
