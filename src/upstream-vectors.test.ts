/**
 * Third-party vectors for every primitive the SDK takes from Web Crypto:
 * Wycheproof X25519, HKDF-SHA256, AES-256-GCM and ML-KEM-768, and C2SP CCTV
 * ML-KEM-768. The files are vendored in `vectors/`, pinned to an upstream
 * commit and a SHA-256 in `vectors/SOURCES.json`.
 *
 * Each vector runs through the Web Crypto call the SDK makes, with the SDK's
 * parameters (`vectors.fixture.ts`). X25519 also runs through the SDK itself:
 * the vector's public key becomes an envelope's ephemeral half and `open` must
 * agree with Wycheproof about the shared secret, or refuse the point.
 *
 * Where the runtime deliberately differs from Wycheproof's verdict, the
 * difference is asserted, not skipped, and named in `DIVERGENCES` so a change in
 * runtime behaviour fails here.
 */

import { describe, expect, it, vi } from "vitest";
import { base64Encode } from "./encoding.js";
import { derivePublicKey, fieldAssociatedData, HKDF_INFO_ENVELOPE, open } from "./envelope.js";
import { asPrivateKey, VaultDecryptionError } from "./types.js";
import {
  type AeadGroup,
  type AeadTest,
  type HkdfGroup,
  hex,
  type MlKemGroup,
  nativeMlKemAvailable,
  sha256Hex,
  sources,
  toHex,
  vendoredBytes,
  vendoredJson,
  vendoredText,
  type WycheproofFile,
  webCryptoAesGcm,
  webCryptoHkdf,
  webCryptoMlKemDecapsulate,
  webCryptoMlKemImportPublic,
  webCryptoX25519,
  type XdhGroup,
} from "./vectors.fixture.js";

const WYCHEPROOF = "wycheproof/testvectors_v1";

/**
 * Where the runtime (and so the SDK) answers differently from Wycheproof, on
 * purpose. Wycheproof marks a zero shared secret from a low-order public key
 * "acceptable"; the Web Crypto spec says deriveBits MUST throw on it. The SDK
 * also checks the derived secret itself, so it refuses a low-order ephemeral
 * half on a runtime that returns the zero bytes instead.
 */
const DIVERGENCES = {
  x25519ZeroSharedSecret:
    "Wycheproof: acceptable, all-zero output. Web Crypto and the SDK (its own check): refused.",
  aesGcmIvLength:
    "Wycheproof: valid AES-GCM with IVs of 8-80 and 2056 bits. Node 22 and 25 refuse IVs under 96 bits, " +
    "Node 24 accepts them; all refuse 2056 bits. The SDK only ever uses a 96-bit IV.",
} as const;

async function rejects(promise: Promise<unknown>): Promise<boolean> {
  try {
    await promise;
    return false;
  } catch {
    return true;
  }
}

describe("vectors/SOURCES.json", () => {
  it("pins every vendored file to an upstream commit and the bytes on disk", async () => {
    const all = sources().sources;
    expect(all.map((s) => s.name)).toEqual(["wycheproof", "cctv"]);
    for (const source of all) {
      expect(source.commit).toMatch(/^[0-9a-f]{40}$/);
      for (const file of source.files) {
        expect(file.url).toContain(`/${source.commit}/`);
        expect(file.sha256).toMatch(/^[0-9a-f]{64}$/);
        // vendoredBytes throws on a mismatch; the digest is asserted again here
        // so the failure names the file.
        expect(await sha256Hex(await vendoredBytes(file.path)), file.path).toBe(file.sha256);
      }
    }
  });

  it("refuses a file it does not list", async () => {
    await expect(vendoredBytes("wycheproof/testvectors_v1/not-there.json")).rejects.toThrow(
      /not listed/,
    );
  });
});

describe("Wycheproof X25519 (x25519_test.json)", () => {
  async function load(): Promise<XdhGroup["tests"]> {
    const file = await vendoredJson<WycheproofFile<XdhGroup>>(`${WYCHEPROOF}/x25519_test.json`);
    expect(file.algorithm).toBe("XDH");
    const tests = file.testGroups.filter((g) => g.curve === "curve25519").flatMap((g) => g.tests);
    expect(tests.length).toBe(file.numberOfTests);
    return tests;
  }

  const isZero = (text: string) => /^(00)+$/.test(text);

  it("agrees with every vector through Web Crypto, and refuses every zero shared secret", async () => {
    const tests = await load();
    let agreed = 0;
    let refusedZero = 0;
    for (const t of tests) {
      const label = `tcId ${t.tcId} ${t.comment ?? ""}`;
      if (t.result === "invalid") {
        expect(await rejects(webCryptoX25519(hex(t.private), hex(t.public))), label).toBe(true);
      } else if (isZero(t.shared)) {
        // DIVERGENCES.x25519ZeroSharedSecret
        expect(await rejects(webCryptoX25519(hex(t.private), hex(t.public))), label).toBe(true);
        refusedZero += 1;
      } else {
        expect(toHex(await webCryptoX25519(hex(t.private), hex(t.public))), label).toBe(t.shared);
        agreed += 1;
      }
    }
    expect(DIVERGENCES.x25519ZeroSharedSecret).toBeTruthy();
    expect({ agreed, refusedZero, total: tests.length }).toEqual({
      agreed: 487,
      refusedZero: 31,
      total: 518,
    });
  });

  it("opens, through the SDK, an envelope whose ephemeral half is each vector's public key", async () => {
    const tests = await load();
    const aad = fieldAssociatedData(new Uint8Array(16).fill(0x5a), "wycheproof");
    const nonce = new Uint8Array(12).fill(0x24);
    const plaintext = new TextEncoder().encode("wycheproof x25519");
    let opened = 0;
    let refused = 0;
    for (const t of tests) {
      const label = `tcId ${t.tcId} ${t.comment ?? ""}`;
      const privateKey = asPrivateKey(hex(t.private));
      const recipientPublic = await derivePublicKey(privateKey);
      const ephemeral = hex(t.public);
      // What a writer that skipped the low-order check would have produced:
      // the content key over Wycheproof's shared secret, zero or not.
      const contentKey = await webCryptoHkdf(
        hex(t.shared),
        new Uint8Array([...ephemeral, ...recipientPublic]),
        new TextEncoder().encode(HKDF_INFO_ENVELOPE),
        32,
      );
      const sealed = await webCryptoAesGcm("encrypt", contentKey, nonce, aad, plaintext);
      const envelope = `x25519-hkdf-aesgcm:${base64Encode(new Uint8Array([...ephemeral, ...nonce, ...sealed]))}`;
      if (t.result !== "invalid" && !isZero(t.shared)) {
        expect(await open(envelope, privateKey, aad), label).toEqual(plaintext);
        opened += 1;
      } else {
        await expect(open(envelope, privateKey, aad), label).rejects.toBeInstanceOf(
          VaultDecryptionError,
        );
        refused += 1;
      }
    }
    expect({ opened, refused }).toEqual({ opened: 487, refused: 31 });
  });

  it("refuses every zero shared secret itself, on a runtime that returns it instead of throwing", async () => {
    // DIVERGENCES.x25519ZeroSharedSecret, from the other side: a runtime that
    // follows Wycheproof ("acceptable") hands back the 32 zero bytes. The
    // envelope below is keyed from exactly those bytes, so only the SDK's own
    // check stands between it and an opened plaintext.
    const tests = (await load()).filter((t) => t.result !== "invalid" && isZero(t.shared));
    const aad = fieldAssociatedData(new Uint8Array(16).fill(0x5a), "wycheproof");
    const nonce = new Uint8Array(12).fill(0x24);
    const subtle = globalThis.crypto.subtle;
    const deriveBits = subtle.deriveBits.bind(subtle);
    let zeroed = 0;
    const stub = vi
      .spyOn(subtle, "deriveBits")
      .mockImplementation(async (algorithm, key, length) => {
        if (typeof algorithm === "object" && algorithm.name === "X25519") {
          zeroed += 1;
          return new ArrayBuffer(32);
        }
        return deriveBits(algorithm, key, length);
      });
    try {
      for (const t of tests) {
        const label = `tcId ${t.tcId} ${t.comment ?? ""}`;
        const privateKey = asPrivateKey(hex(t.private));
        const recipientPublic = await derivePublicKey(privateKey);
        const ephemeral = hex(t.public);
        const contentKey = await webCryptoHkdf(
          new Uint8Array(32),
          new Uint8Array([...ephemeral, ...recipientPublic]),
          new TextEncoder().encode(HKDF_INFO_ENVELOPE),
          32,
        );
        const sealed = await webCryptoAesGcm("encrypt", contentKey, nonce, aad, new Uint8Array(1));
        const envelope = `x25519-hkdf-aesgcm:${base64Encode(new Uint8Array([...ephemeral, ...nonce, ...sealed]))}`;
        const before = zeroed;
        await expect(
          open(envelope, privateKey, aad, { recipientPublicKey: recipientPublic }),
          label,
        ).rejects.toBeInstanceOf(VaultDecryptionError);
        // The refusal came after the runtime answered, not from the runtime.
        expect(zeroed, label).toBe(before + 1);
      }
    } finally {
      stub.mockRestore();
    }
    expect(tests.length).toBe(31);
  });
});

describe("Wycheproof HKDF-SHA256 (hkdf_sha256_test.json)", () => {
  it("derives every valid okm and refuses every oversized request", async () => {
    const file = await vendoredJson<WycheproofFile<HkdfGroup>>(
      `${WYCHEPROOF}/hkdf_sha256_test.json`,
    );
    expect(file.algorithm).toBe("HKDF-SHA-256");
    const tests = file.testGroups.flatMap((g) => g.tests);
    expect(tests.length).toBe(file.numberOfTests);
    let valid = 0;
    let invalid = 0;
    for (const t of tests) {
      const label = `tcId ${t.tcId} ${t.comment ?? ""}`;
      const derive = webCryptoHkdf(hex(t.ikm), hex(t.salt), hex(t.info), t.size);
      if (t.result === "invalid") {
        expect(await rejects(derive), label).toBe(true);
        invalid += 1;
      } else {
        expect(toHex(await derive), label).toBe(t.okm);
        valid += 1;
      }
    }
    expect({ valid, invalid }).toEqual({ valid: 83, invalid: 3 });
  });
});

describe("Wycheproof AES-256-GCM (aes_gcm_test.json)", () => {
  async function groups(): Promise<readonly AeadGroup[]> {
    const file = await vendoredJson<WycheproofFile<AeadGroup>>(`${WYCHEPROOF}/aes_gcm_test.json`);
    expect(file.algorithm).toBe("AES-GCM");
    return file.testGroups.filter((g) => g.keySize === 256 && g.tagSize === 128);
  }

  async function agrees(t: AeadTest): Promise<boolean> {
    const sealed = await webCryptoAesGcm("encrypt", hex(t.key), hex(t.iv), hex(t.aad), hex(t.msg));
    const opened = await webCryptoAesGcm(
      "decrypt",
      hex(t.key),
      hex(t.iv),
      hex(t.aad),
      hex(t.ct + t.tag),
    );
    return toHex(sealed) === t.ct + t.tag && toHex(opened) === t.msg;
  }

  it("the SDK's profile (256-bit key, 96-bit IV, 128-bit tag): every vector, both ways", async () => {
    let valid = 0;
    let invalid = 0;
    for (const group of (await groups()).filter((g) => g.ivSize === 96)) {
      for (const t of group.tests) {
        const label = `tcId ${t.tcId} ${t.comment ?? ""}`;
        if (t.result === "invalid") {
          const open = webCryptoAesGcm(
            "decrypt",
            hex(t.key),
            hex(t.iv),
            hex(t.aad),
            hex(t.ct + t.tag),
          );
          expect(await rejects(open), label).toBe(true);
          invalid += 1;
        } else {
          expect(await agrees(t), label).toBe(true);
          valid += 1;
        }
      }
    }
    expect({ valid, invalid }).toEqual({ valid: 39, invalid: 27 });
  });

  it("other IV lengths: never a wrong answer, though a runtime may refuse a valid one", async () => {
    // DIVERGENCES.aesGcmIvLength
    let agreed = 0;
    let refused = 0;
    let invalid = 0;
    for (const group of (await groups()).filter((g) => g.ivSize !== 96)) {
      for (const t of group.tests) {
        const label = `tcId ${t.tcId} ${t.comment ?? ""} (iv ${group.ivSize} bits)`;
        if (t.result === "invalid") {
          const open = webCryptoAesGcm(
            "decrypt",
            hex(t.key),
            hex(t.iv),
            hex(t.aad),
            hex(t.ct + t.tag),
          );
          expect(await rejects(open), label).toBe(true);
          invalid += 1;
          continue;
        }
        let answer: boolean | "refused";
        try {
          answer = await agrees(t);
        } catch {
          answer = "refused";
        }
        expect(answer, label).not.toBe(false);
        if (answer === "refused") refused += 1;
        else agreed += 1;
      }
    }
    expect({ total: agreed + refused, invalid }).toEqual({ total: 37, invalid: 2 });
    expect(DIVERGENCES.aesGcmIvLength).toBeTruthy();
  });
});

const mlKem = await nativeMlKemAvailable();
// Node 24 and later ship ML-KEM-768, and CI sets the flag on Node 24: there a
// missing algorithm must fail rather than turn the ML-KEM suites into a skip.
// The check always runs, so CI's "nothing skipped on Node 24" assertion holds.
const nodeMajor = Number(process.versions.node.split(".")[0]);
const requireMlKem = nodeMajor >= 24 || process.env["VAULT_SDK_REQUIRE_NATIVE_XWING"] === "1";

describe("ML-KEM-768 on this runtime", () => {
  it("is available wherever it is required (Node 24+)", () => {
    expect(mlKem || !requireMlKem).toBe(true);
  });
});

describe.runIf(mlKem)("Wycheproof ML-KEM-768 (mlkem_768_test.json)", () => {
  it("decapsulates every valid vector from its seed, and refuses every malformed input", async () => {
    const file = await vendoredJson<WycheproofFile<MlKemGroup>>(
      `${WYCHEPROOF}/mlkem_768_test.json`,
    );
    expect(file.algorithm).toBe("ML-KEM");
    const tests = file.testGroups
      .filter((g) => g.parameterSet === "ML-KEM-768")
      .flatMap((g) => g.tests);
    expect(tests.length).toBe(file.numberOfTests);
    let valid = 0;
    let invalid = 0;
    for (const t of tests) {
      const label = `tcId ${t.tcId} ${t.comment ?? ""}`;
      const run = webCryptoMlKemDecapsulate(hex(t.seed), hex(t.c));
      if (t.result === "invalid") {
        expect(await rejects(run), label).toBe(true);
        invalid += 1;
      } else {
        const { publicKey, sharedSecret } = await run;
        if (t.ek !== undefined) expect(toHex(publicKey), label).toBe(t.ek);
        expect(toHex(sharedSecret), label).toBe(t.K);
        valid += 1;
      }
    }
    expect({ valid, invalid }).toEqual({ valid: 161, invalid: 40 });
  });
});

describe.runIf(mlKem)("C2SP CCTV ML-KEM-768", () => {
  it("modulus: every encapsulation key with an out-of-range coefficient is refused at import", async () => {
    const keys = (await vendoredText("cctv/ML-KEM/modulus/ML-KEM-768.txt.gz"))
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    for (const [index, key] of keys.entries()) {
      expect(key.length, `line ${index + 1}`).toBe(1184 * 2);
      expect(await rejects(webCryptoMlKemImportPublic(hex(key))), `line ${index + 1}`).toBe(true);
    }
    expect(keys.length).toBe(780);
  });
});
