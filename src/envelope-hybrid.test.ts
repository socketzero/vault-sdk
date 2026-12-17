/**
 * The X-Wing envelope: the construction, the golden vector, and every way the
 * two algorithms must not be confused for each other.
 *
 * The hybrid paths run on every Node version: with noble injected as `kem`, or
 * with noble behind a stubbed `subtle` for the default adapter. The real Web
 * Crypto X-Wing runs only where the runtime has it.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { parseUuid } from "./bundle/layout.js";
import { base64Decode, base64Encode } from "./encoding.js";
import {
  containsSealedEnvelope,
  derivePublicKey,
  ENVELOPE_OVERHEAD_BYTES,
  envelopeOverhead,
  fieldAssociatedData,
  formatEnvelope,
  generateKeyPair,
  generateX25519KeyPair,
  HKDF_INFO_ENVELOPE,
  HKDF_INFO_HYBRID_ENVELOPE,
  HYBRID_ENVELOPE_OVERHEAD_BYTES,
  isSealedEnvelope,
  NONCE_BYTES,
  open,
  parseEnvelope,
  parseEnvelopeBytes,
  recoveryAssociatedData,
  requestedAlgorithm,
  seal,
  TAG_BYTES,
} from "./envelope.js";
import {
  computeGoldenEnvelope,
  GOLDEN,
  GOLDEN_ENVELOPE,
  goldenAssociatedData,
  goldenPublicKey,
} from "./golden-envelope.fixture.js";
import {
  cryptoWithoutKemMethods,
  nativeXWingAvailable,
  nobleCrypto,
  nobleHybridKem,
} from "./hybrid-kem.fixture.js";
import { type HybridKem, XWING_CIPHERTEXT_BYTES } from "./hybrid-kem.js";
import {
  asPrivateKey,
  EnvelopeFormatError,
  HYBRID_SEAL_ALGORITHM,
  HybridKemUnavailableError,
  type PrivateKey,
  type PublicKey,
  SEAL_ALGORITHM,
  type SealAlgorithm,
  VaultDecryptionError,
  VaultError,
} from "./types.js";

const native = await nativeXWingAvailable();
const kem = nobleHybridKem;
const H = HYBRID_SEAL_ALGORITHM;
const utf8 = new TextEncoder();
const AAD = fieldAssociatedData(parseUuid("018f2a3b-0000-7000-8000-000000000001"), "password");

afterEach(() => {
  vi.unstubAllGlobals();
});

async function hybridGroup() {
  return generateKeyPair({ algorithm: H, kem });
}

function payloadOf(envelope: string): Uint8Array {
  return base64Decode(envelope.slice(envelope.indexOf(":") + 1));
}

function flipped(envelope: string, index: number): string {
  const payload = payloadOf(envelope);
  payload[index] = (payload[index] ?? 0) ^ 0x01;
  return `${envelope.slice(0, envelope.indexOf(":"))}:${base64Encode(payload)}`;
}

describe("constants", () => {
  it("states the hybrid overhead as the sum of its three fixed parts", () => {
    expect(XWING_CIPHERTEXT_BYTES + NONCE_BYTES + TAG_BYTES).toBe(HYBRID_ENVELOPE_OVERHEAD_BYTES);
    expect(HYBRID_ENVELOPE_OVERHEAD_BYTES).toBe(1148);
    expect(ENVELOPE_OVERHEAD_BYTES).toBe(60);
    expect(envelopeOverhead(SEAL_ALGORITHM)).toBe(60);
    expect(envelopeOverhead(H)).toBe(1148);
  });

  it("keeps the hybrid content key under its own info string", () => {
    expect(HKDF_INFO_HYBRID_ENVELOPE).toBe("socket0/v2");
    expect(HKDF_INFO_HYBRID_ENVELOPE).not.toBe(HKDF_INFO_ENVELOPE);
  });

  it("refuses an algorithm it does not speak", () => {
    const unknown = "rsa-oaep" as SealAlgorithm;
    expect(() => envelopeOverhead(unknown)).toThrow(EnvelopeFormatError);
    expect(() => requestedAlgorithm(unknown)).toThrow('unsupported algorithm "rsa-oaep"');
    expect(requestedAlgorithm(undefined)).toBe(SEAL_ALGORITHM);
  });
});

describe("keys", () => {
  it("generates X25519 unless asked, and X-Wing with a fresh 32-byte seed when asked", async () => {
    const [x, first, second] = await Promise.all([generateKeyPair(), hybridGroup(), hybridGroup()]);
    expect(x.publicKey).toHaveLength(32);
    expect(first.publicKey).toHaveLength(1216);
    expect(first.privateKey).toHaveLength(32);
    expect(first.privateKey).not.toEqual(second.privateKey);
    expect(await derivePublicKey(first.privateKey, { algorithm: H, kem })).toEqual(first.publicKey);
  });

  it("derives the same seed's two public halves differently", async () => {
    const seed = asPrivateKey(GOLDEN.seed);
    expect(await derivePublicKey(seed)).toHaveLength(32);
    expect(await derivePublicKey(seed, { algorithm: H, kem })).toEqual(goldenPublicKey());
  });

  it("refuses an unknown algorithm before generating anything", async () => {
    await expect(generateKeyPair({ algorithm: "rsa" as SealAlgorithm })).rejects.toThrow(
      VaultError,
    );
    await expect(
      derivePublicKey(asPrivateKey(GOLDEN.seed), { algorithm: "rsa" as SealAlgorithm }),
    ).rejects.toThrow(VaultError);
  });

  it("binds a hybrid K1 public half into a recovery entry's AAD", () => {
    const xwing = goldenPublicKey() as PublicKey;
    const aad = recoveryAssociatedData("g", xwing);
    expect(aad).toHaveLength(4 + 1 + 4 + 8 + 4 + 1216);
    expect(() => recoveryAssociatedData("g", new Uint8Array(33) as unknown as PublicKey)).toThrow(
      "a K1 public key must be 32 (X25519) or 1216 (X-Wing) raw bytes, received 33",
    );
  });
});

describe("the golden envelope", () => {
  it("is what an independent writer computes from the fixed inputs", async () => {
    expect(await computeGoldenEnvelope()).toBe(GOLDEN_ENVELOPE);
    expect(fieldAssociatedData(GOLDEN.connectionUuid, GOLDEN.fieldName)).toEqual(
      goldenAssociatedData(),
    );
  });

  it("opens under the SDK with noble as the KEM", async () => {
    const opened = await open(GOLDEN_ENVELOPE, asPrivateKey(GOLDEN.seed), goldenAssociatedData(), {
      kem,
    });
    expect(opened).toEqual(GOLDEN.plaintext);
  });

  it("opens under the SDK through the default adapter over a stubbed subtle", async () => {
    vi.stubGlobal("crypto", nobleCrypto());
    const opened = await open(GOLDEN_ENVELOPE, asPrivateKey(GOLDEN.seed), goldenAssociatedData());
    expect(opened).toEqual(GOLDEN.plaintext);
  });

  it.runIf(native)("opens under the runtime's own Web Crypto X-Wing", async () => {
    const opened = await open(GOLDEN_ENVELOPE, asPrivateKey(GOLDEN.seed), goldenAssociatedData());
    expect(opened).toEqual(GOLDEN.plaintext);
  });

  it("parses into views over one payload, the encapsulation first", () => {
    const parts = parseEnvelope(GOLDEN_ENVELOPE);
    expect(parts.algorithm).toBe(H);
    expect(parts.encapsulation).toHaveLength(1120);
    expect(parts.ephemeralPublicKey).toBe(parts.encapsulation);
    expect(parts.nonce).toEqual(GOLDEN.nonce);
    expect(parts.ciphertextAndTag).toHaveLength(GOLDEN.plaintext.length + TAG_BYTES);
    expect(parts.nonce.buffer).toBe(parts.encapsulation.buffer);
  });
});

describe("seal / open", () => {
  it("round-trips with an injected KEM, and the length picks the algorithm", async () => {
    const group = await hybridGroup();
    const envelope = await seal(utf8.encode("secret"), group.publicKey, AAD, { kem });

    expect(envelope.startsWith(`${H}:`)).toBe(true);
    expect(await open(envelope, group.privateKey, AAD, { kem })).toEqual(utf8.encode("secret"));
    expect(
      await open(envelope, group.privateKey, AAD, { kem, recipientPublicKey: group.publicKey }),
    ).toEqual(utf8.encode("secret"));
  });

  it("round-trips through the default adapter over a stubbed subtle", async () => {
    vi.stubGlobal("crypto", nobleCrypto());
    const group = await generateKeyPair({ algorithm: H });
    const envelope = await seal(utf8.encode("secret"), group.publicKey, AAD);
    expect(await open(envelope, group.privateKey, AAD, group.publicKey)).toEqual(
      utf8.encode("secret"),
    );
  });

  it.runIf(native)("round-trips on the runtime's own X-Wing, and with noble across", async () => {
    const group = await generateKeyPair({ algorithm: H });
    const envelope = await seal(utf8.encode("secret"), group.publicKey, AAD);
    expect(await open(envelope, group.privateKey, AAD)).toEqual(utf8.encode("secret"));
    expect(await open(envelope, group.privateKey, AAD, { kem })).toEqual(utf8.encode("secret"));
    const fromNoble = await seal(utf8.encode("back"), group.publicKey, AAD, { kem });
    expect(await open(fromNoble, group.privateKey, AAD)).toEqual(utf8.encode("back"));
  });

  it.each([0, 1, 31, 1000])("is exactly 1148 bytes larger than a %i-byte plaintext", async (n) => {
    const group = await hybridGroup();
    const envelope = await seal(new Uint8Array(n), group.publicKey, AAD, { kem });
    expect(payloadOf(envelope)).toHaveLength(n + HYBRID_ENVELOPE_OVERHEAD_BYTES);
  });

  it("opens the tagless payload when told the algorithm, by name or by key", async () => {
    const group = await hybridGroup();
    const envelope = await seal(utf8.encode("bytes"), group.publicKey, AAD, { kem });
    const payload = payloadOf(envelope);

    expect(await open(payload, group.privateKey, AAD, { algorithm: H, kem })).toEqual(
      utf8.encode("bytes"),
    );
    expect(
      await open(payload, group.privateKey, AAD, { recipientPublicKey: group.publicKey, kem }),
    ).toEqual(utf8.encode("bytes"));
    // Untold, bytes are X25519 — what a bundle held before X-Wing — and fail.
    await expect(open(payload, group.privateKey, AAD, { kem })).rejects.toBeInstanceOf(
      VaultDecryptionError,
    );
  });

  it("still opens an X25519 envelope with the options form", async () => {
    const group = await generateX25519KeyPair();
    const envelope = await seal(utf8.encode("x"), group.publicKey, AAD);
    expect(await open(envelope, group.privateKey, AAD, { algorithm: SEAL_ALGORITHM, kem })).toEqual(
      utf8.encode("x"),
    );
    expect(await open(payloadOf(envelope), group.privateKey, AAD, {})).toEqual(utf8.encode("x"));
  });
});

describe("the downgrade refusal", () => {
  it("refuses an X25519 envelope where X-Wing was stated", async () => {
    const x = await generateX25519KeyPair();
    const envelope = await seal(utf8.encode("weak"), x.publicKey, AAD);

    await expect(open(envelope, x.privateKey, AAD, { algorithm: H, kem })).rejects.toThrow(
      `the envelope is ${SEAL_ALGORITHM} but the recipient is ${H}; refusing to open it`,
    );
  });

  it("refuses an X25519 envelope presented to a hybrid public half", async () => {
    const group = await hybridGroup();
    const x = await generateX25519KeyPair();
    const swapped = await seal(utf8.encode("weak"), x.publicKey, AAD);

    await expect(
      open(swapped, group.privateKey, AAD, { recipientPublicKey: group.publicKey, kem }),
    ).rejects.toBeInstanceOf(EnvelopeFormatError);
  });

  it("refuses a hybrid envelope presented to an X25519 public half, positionally too", async () => {
    const group = await hybridGroup();
    const x = await generateX25519KeyPair();
    const envelope = await seal(utf8.encode("strong"), group.publicKey, AAD, { kem });

    await expect(open(envelope, x.privateKey, AAD, x.publicKey)).rejects.toBeInstanceOf(
      EnvelopeFormatError,
    );
  });

  it("refuses options that contradict each other", async () => {
    const group = await hybridGroup();
    const envelope = await seal(utf8.encode("s"), group.publicKey, AAD, { kem });

    for (const input of [envelope, payloadOf(envelope)]) {
      await expect(
        open(input, group.privateKey, AAD, {
          algorithm: SEAL_ALGORITHM,
          recipientPublicKey: group.publicKey,
          kem,
        }),
      ).rejects.toThrow(`the stated algorithm ${SEAL_ALGORITHM} contradicts a ${H} public key`);
    }
  });

  it("refuses raw bytes below the stated algorithm's overhead", async () => {
    const group = await hybridGroup();
    await expect(
      open(new Uint8Array(1147), group.privateKey, AAD, { algorithm: H, kem }),
    ).rejects.toThrow("envelope payload is 1147 bytes, below the 1148-byte overhead");
    await expect(
      open(new Uint8Array(1200), group.privateKey, AAD, { algorithm: "rsa" as SealAlgorithm }),
    ).rejects.toBeInstanceOf(EnvelopeFormatError);
  });
});

describe("open rejects everything that is not the exact original", () => {
  it.each([
    ["the ML-KEM ciphertext", 0],
    ["the ML-KEM ciphertext's end", 1087],
    ["the X25519 ephemeral", 1088],
    ["the nonce", 1120],
    ["the ciphertext", 1132],
    ["the tag", 1132 + 6 + 3],
  ])("fails on one flipped bit in %s", async (_name, index) => {
    const group = await hybridGroup();
    const envelope = await seal(utf8.encode("sixsix"), group.publicKey, AAD, { kem });

    await expect(open(flipped(envelope, index), group.privateKey, AAD, { kem })).rejects.toThrow(
      VaultDecryptionError,
    );
  });

  it.each([
    ["all zero", new Uint8Array(32)],
    ["order one", Uint8Array.from({ length: 32 }, (_v, i) => (i === 0 ? 1 : 0))],
  ])("maps a low-order X25519 half (%s) to the one decryption error", async (_name, point) => {
    const group = await hybridGroup();
    const payload = payloadOf(await seal(utf8.encode("s"), group.publicKey, AAD, { kem }));
    payload.set(point, 1088);
    const forged = formatEnvelope(payload, H);

    await expect(open(forged, group.privateKey, AAD, { kem })).rejects.toThrow(
      VaultDecryptionError,
    );
  });

  it.runIf(native)("maps the runtime's own low-order refusal the same way", async () => {
    const group = await generateKeyPair({ algorithm: H });
    const payload = payloadOf(await seal(utf8.encode("s"), group.publicKey, AAD));
    payload.fill(0, 1088, 1120);

    await expect(open(formatEnvelope(payload, H), group.privateKey, AAD)).rejects.toThrow(
      VaultDecryptionError,
    );
  });

  it("fails under another group, another AAD, or a wrong public half for the salt", async () => {
    const [group, other] = await Promise.all([hybridGroup(), hybridGroup()]);
    const envelope = await seal(utf8.encode("s"), group.publicKey, AAD, { kem });

    await expect(open(envelope, other.privateKey, AAD, { kem })).rejects.toThrow(
      VaultDecryptionError,
    );
    await expect(open(envelope, group.privateKey, new Uint8Array(0), { kem })).rejects.toThrow(
      VaultDecryptionError,
    );
    const error = await open(envelope, group.privateKey, AAD, {
      kem,
      recipientPublicKey: other.publicKey,
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(VaultDecryptionError);
    expect((error as Error).message).toBe("decryption failed");
    expect((error as Error).cause).toBeUndefined();
  });

  it("calls whatever a KEM throws on the attacker's bytes a decryption failure", async () => {
    const group = await hybridGroup();
    const envelope = await seal(utf8.encode("s"), group.publicKey, AAD, { kem });
    const throwing: HybridKem = {
      ...kem,
      decapsulate: async () => {
        throw new DOMException("bad", "OperationError");
      },
    };

    await expect(open(envelope, group.privateKey, AAD, { kem: throwing })).rejects.toThrow(
      VaultDecryptionError,
    );
  });
});

describe("what open must NOT call a decryption failure", () => {
  it("reports a runtime without X-Wing as unavailable, with or without the public half", async () => {
    const group = await hybridGroup();
    const envelope = await seal(utf8.encode("s"), group.publicKey, AAD, { kem });
    vi.stubGlobal("crypto", cryptoWithoutKemMethods());

    await expect(open(envelope, group.privateKey, AAD)).rejects.toBeInstanceOf(
      HybridKemUnavailableError,
    );
    await expect(open(envelope, group.privateKey, AAD, group.publicKey)).rejects.toBeInstanceOf(
      HybridKemUnavailableError,
    );
    await expect(seal(utf8.encode("s"), group.publicKey, AAD)).rejects.toBeInstanceOf(
      HybridKemUnavailableError,
    );
    await expect(derivePublicKey(group.privateKey, { algorithm: H })).rejects.toBeInstanceOf(
      HybridKemUnavailableError,
    );
    await expect(generateKeyPair({ algorithm: H })).rejects.toBeInstanceOf(
      HybridKemUnavailableError,
    );
  });

  it("keeps a port that breaks its length contract loud", async () => {
    const group = await hybridGroup();
    const envelope = await seal(utf8.encode("s"), group.publicKey, AAD, { kem });
    const short: HybridKem = { ...kem, decapsulate: async () => new Uint8Array(16) };

    const error = await open(envelope, group.privateKey, AAD, { kem: short }).catch(
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(VaultError);
    expect(error).not.toBeInstanceOf(VaultDecryptionError);
  });

  it("keeps a wrong-sized seed loud, with or without the public half", async () => {
    const group = await hybridGroup();
    const envelope = await seal(utf8.encode("s"), group.publicKey, AAD, { kem });
    const short = new Uint8Array(31) as unknown as PrivateKey;

    for (const options of [{ kem }, { kem, recipientPublicKey: group.publicKey }]) {
      const error = await open(envelope, short, AAD, options).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(VaultError);
      expect(error).not.toBeInstanceOf(VaultDecryptionError);
    }
  });
});

describe("format helpers", () => {
  it("formats and parses a hybrid payload, and refuses one below 1148 bytes", () => {
    const payload = Uint8Array.from({ length: 1150 }, (_v, i) => i & 0xff);
    const envelope = formatEnvelope(payload, H);
    expect(envelope.startsWith(`${H}:`)).toBe(true);
    expect(parseEnvelope(envelope).ciphertextAndTag).toHaveLength(1150 - 1120 - 12);
    expect(parseEnvelopeBytes(payload, H).encapsulation).toEqual(payload.subarray(0, 1120));
    expect(() => formatEnvelope(payload.subarray(0, 1147), H)).toThrow(EnvelopeFormatError);
    expect(() => parseEnvelope(`${H}:${base64Encode(new Uint8Array(60))}`)).toThrow(
      "envelope payload is 60 bytes, below the 1148-byte overhead",
    );
  });

  it("isSealedEnvelope accepts a whole envelope of either algorithm and nothing else", async () => {
    const x = await generateX25519KeyPair();
    const xEnvelope = await seal(utf8.encode("s"), x.publicKey, AAD);

    expect(isSealedEnvelope(xEnvelope)).toBe(true);
    expect(isSealedEnvelope(GOLDEN_ENVELOPE)).toBe(true);
    expect(isSealedEnvelope(`${xEnvelope} `)).toBe(false);
    expect(isSealedEnvelope(`${H}:AAAA`)).toBe(false);
    expect(isSealedEnvelope("rsa-oaep:AAAA")).toBe(false);
    expect(isSealedEnvelope(42)).toBe(false);
    expect(isSealedEnvelope(undefined)).toBe(false);
  });

  it("containsSealedEnvelope finds either prefix anywhere in text", () => {
    expect(containsSealedEnvelope(`log: value=${SEAL_ALGORITHM}:AAAA`)).toBe(true);
    expect(containsSealedEnvelope(`{"v":"${H}:AAAA"}`)).toBe(true);
    expect(containsSealedEnvelope("xwing-hkdf-aesgcm")).toBe(false);
    expect(containsSealedEnvelope("nothing sealed here")).toBe(false);
  });
});
