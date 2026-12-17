import { describe, expect, it, vi } from "vitest";
import { base64Decode } from "./encoding.js";
import {
  derivePublicKey,
  fieldAssociatedData,
  open,
  recoveryAssociatedData,
  seal,
} from "./envelope.js";
import { generateGroup, rotateGroup } from "./group.js";
import { nobleHybridKem } from "./hybrid-kem.fixture.js";
import type { HybridKem } from "./hybrid-kem.js";
import { openRecovery, sealRecovery } from "./recovery.js";
import type { ApiKeyBytes, PrivateKey, PublicKey, SealAlgorithm, SealedField } from "./types.js";
import {
  asApiKeyBytes,
  HYBRID_SEAL_ALGORITHM,
  SEAL_ALGORITHM,
  VaultDecryptionError,
  VaultError,
} from "./types.js";

const TENANT = "tenant_01JC0000000000000000000000";
const GROUP = "default";
const OTHER_GROUP = "staging";
const CONNECTION = new Uint8Array(16).fill(7);

function apiKeyBytes(): ApiKeyBytes {
  return asApiKeyBytes(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

function bytes(key: PrivateKey | PublicKey): number[] {
  return Array.from(key);
}

async function sealedField(publicKey: PublicKey, value: string): Promise<SealedField> {
  const aad = fieldAssociatedData(CONNECTION, "password");
  return {
    identity: { connectionUuid: CONNECTION, fieldName: "password" },
    envelope: await seal(new TextEncoder().encode(value), publicKey, aad),
  };
}

describe("recoveryAssociatedData", () => {
  it("binds the group id and the K1 public half, so either changing gives different bytes", async () => {
    const k1 = await generateGroup();
    const other = await generateGroup();
    const base = recoveryAssociatedData(GROUP, k1.publicKey);

    expect(Array.from(recoveryAssociatedData(GROUP, k1.publicKey))).toEqual(Array.from(base));
    expect(Array.from(recoveryAssociatedData(OTHER_GROUP, k1.publicKey))).not.toEqual(
      Array.from(base),
    );
    expect(Array.from(recoveryAssociatedData(GROUP, other.publicKey))).not.toEqual(
      Array.from(base),
    );
  });

  it('is the length-prefixed AAD(group_id, "recovery", k1_public)', async () => {
    const k1 = await generateGroup();
    const aad = recoveryAssociatedData(GROUP, k1.publicKey);
    const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);

    expect(view.getUint32(0, false)).toBe(GROUP.length);
    expect(new TextDecoder().decode(aad.subarray(4, 4 + GROUP.length))).toBe(GROUP);
    const second = 4 + GROUP.length;
    expect(view.getUint32(second, false)).toBe("recovery".length);
    expect(new TextDecoder().decode(aad.subarray(second + 4, second + 12))).toBe("recovery");
    const third = second + 12;
    expect(view.getUint32(third, false)).toBe(32);
    expect(Array.from(aad.subarray(third + 4))).toEqual(bytes(k1.publicKey));
  });
});

describe("sealRecovery / openRecovery", () => {
  it("round-trips K1's private half through K0", async () => {
    const k0 = await generateGroup();
    const k1 = await generateGroup();

    const entry = await sealRecovery(k1.privateKey, k0.publicKey, GROUP, {
      algorithm: SEAL_ALGORITHM,
    });
    const recovered = await openRecovery(entry, k0.privateKey, GROUP, k1.publicKey);

    expect(bytes(recovered)).toEqual(bytes(k1.privateKey));
  });

  it("needs only K0's public half to seal — the phrase is never required to write an entry", async () => {
    const k0 = await generateGroup();
    const k1 = await generateGroup();
    // The signature is the proof: no private K0 goes in.
    const entry = await sealRecovery(k1.privateKey, k0.publicKey, GROUP, {
      algorithm: SEAL_ALGORITHM,
    });
    expect(entry.startsWith(`${entry.split(":")[0]}:`)).toBe(true);
  });

  it("refuses the wrong K0", async () => {
    const k0 = await generateGroup();
    const wrongK0 = await generateGroup();
    const k1 = await generateGroup();
    const entry = await sealRecovery(k1.privateKey, k0.publicKey, GROUP, {
      algorithm: SEAL_ALGORITHM,
    });

    await expect(
      openRecovery(entry, wrongK0.privateKey, GROUP, k1.publicKey),
    ).rejects.toBeInstanceOf(VaultDecryptionError);
  });

  it("refuses an entry moved to another group", async () => {
    const k0 = await generateGroup();
    const k1 = await generateGroup();
    const entry = await sealRecovery(k1.privateKey, k0.publicKey, GROUP, {
      algorithm: SEAL_ALGORITHM,
    });

    await expect(
      openRecovery(entry, k0.privateKey, OTHER_GROUP, k1.publicKey),
    ).rejects.toBeInstanceOf(VaultDecryptionError);
  });

  it("refuses an entry replayed against another generation's public half", async () => {
    const k0 = await generateGroup();
    const oldK1 = await generateGroup();
    const newK1 = await generateGroup();
    const oldEntry = await sealRecovery(oldK1.privateKey, k0.publicKey, GROUP, {
      algorithm: SEAL_ALGORITHM,
    });

    await expect(
      openRecovery(oldEntry, k0.privateKey, GROUP, newK1.publicKey),
    ).rejects.toBeInstanceOf(VaultDecryptionError);
  });
});

describe("openRecovery against a forged entry", () => {
  it("refuses a payload that is not a 32-byte private half, sealed under the right binding", async () => {
    const k0 = await generateGroup();
    const k1 = await generateGroup();
    const forged = await seal(
      new Uint8Array(16),
      k0.publicKey,
      recoveryAssociatedData(GROUP, k1.publicKey),
    );

    await expect(openRecovery(forged, k0.privateKey, GROUP, k1.publicKey)).rejects.toBeInstanceOf(
      VaultDecryptionError,
    );
  });

  it("refuses another private half sealed under this generation's binding", async () => {
    const k0 = await generateGroup();
    const k1 = await generateGroup();
    const impostor = await generateGroup();
    const forged = await seal(
      impostor.privateKey,
      k0.publicKey,
      recoveryAssociatedData(GROUP, k1.publicKey),
    );

    await expect(openRecovery(forged, k0.privateKey, GROUP, k1.publicKey)).rejects.toBeInstanceOf(
      VaultDecryptionError,
    );
  });
});

describe("rotateGroup with a recovery key", () => {
  it("returns a recovery entry for the new K1 when K0's public half is given", async () => {
    const k0 = await generateGroup();
    const old = await generateGroup();
    const fields = [await sealedField(old.publicKey, "hunter2")];

    const rotation = await rotateGroup(
      old.privateKey,
      fields,
      [apiKeyBytes()],
      TENANT,
      GROUP,
      k0.publicKey,
    );

    expect(rotation.recovery).toBeDefined();
    const recovered = await openRecovery(
      rotation.recovery as NonNullable<typeof rotation.recovery>,
      k0.privateKey,
      GROUP,
      rotation.publicKey,
    );
    expect(bytes(recovered)).toEqual(bytes(rotation.privateKey));
  });

  it("returns no recovery entry when K0 is not given", async () => {
    const old = await generateGroup();
    const rotation = await rotateGroup(
      old.privateKey,
      [],
      [apiKeyBytes()],
      TENANT,
      GROUP,
      undefined,
      {
        algorithm: SEAL_ALGORITHM,
      },
    );
    expect(rotation.recovery).toBeUndefined();
  });

  it("the phrase survives the rotation: K0 opens every field of the new generation", async () => {
    const k0 = await generateGroup();
    const old = await generateGroup();
    const fields = [await sealedField(old.publicKey, "hunter2")];

    const rotation = await rotateGroup(
      old.privateKey,
      fields,
      [apiKeyBytes()],
      TENANT,
      GROUP,
      k0.publicKey,
    );
    const k1 = await openRecovery(
      rotation.recovery as NonNullable<typeof rotation.recovery>,
      k0.privateKey,
      GROUP,
      await derivePublicKey(rotation.privateKey),
    );
    const field = rotation.fields[0] as SealedField;
    const plaintext = await open(field.envelope, k1, fieldAssociatedData(CONNECTION, "password"));

    expect(new TextDecoder().decode(plaintext)).toBe("hunter2");
  });

  it("refuses an empty bucket even with a recovery key — K0 is not a key in the bucket", async () => {
    const k0 = await generateGroup();
    const old = await generateGroup();
    await expect(
      rotateGroup(old.privateKey, [], [], TENANT, GROUP, k0.publicKey, {
        algorithm: SEAL_ALGORITHM,
      }),
    ).rejects.toBeInstanceOf(RangeError);
  });
});

describe("recovery with X-Wing", () => {
  const kem = nobleHybridKem;
  const H = HYBRID_SEAL_ALGORITHM;

  it("seals a hybrid K1 to a hybrid K0 and opens it back", async () => {
    const [k1, k0] = await Promise.all([
      generateGroup({ algorithm: H, kem }),
      generateGroup({ algorithm: H, kem }),
    ]);
    const entry = await sealRecovery(k1.privateKey, k0.publicKey, GROUP, { algorithm: H, kem });

    expect(entry.startsWith(`${H}:`)).toBe(true);
    const opened = await openRecovery(entry, k0.privateKey, GROUP, k1.publicKey, { kem });
    expect(bytes(opened)).toEqual(bytes(k1.privateKey));
  });

  it("refuses to seal unless K1's algorithm is named: a hybrid seed passes for an X25519 one", async () => {
    // Both private halves are 32 bytes, so the library cannot tell them apart.
    // Assuming X25519 would seal this X-Wing seed to an X25519 recovery key.
    const [k1, weakK0] = await Promise.all([generateGroup({ algorithm: H, kem }), generateGroup()]);
    const watched: HybridKem = { ...kem, encapsulate: vi.fn(kem.encapsulate) };
    const unnamed = sealRecovery as unknown as (
      k1PrivateKey: PrivateKey,
      recoveryPublicKey: PublicKey,
      groupId: string,
      options?: { readonly kem?: HybridKem },
    ) => Promise<string>;

    await expect(unnamed(k1.privateKey, weakK0.publicKey, GROUP)).rejects.toThrow(
      /name K1's algorithm/,
    );
    await expect(
      unnamed(k1.privateKey, weakK0.publicKey, GROUP, { kem: watched }),
    ).rejects.toBeInstanceOf(VaultError);
    expect(watched.encapsulate).not.toHaveBeenCalled();
  });

  it("seals an X25519 K1 to a hybrid K0: the stronger key may hold the weaker", async () => {
    const [k1, k0] = await Promise.all([generateGroup(), generateGroup({ algorithm: H, kem })]);
    const entry = await sealRecovery(k1.privateKey, k0.publicKey, GROUP, {
      algorithm: SEAL_ALGORITHM,
      kem,
    });

    expect(entry.startsWith(`${H}:`)).toBe(true);
    const opened = await openRecovery(entry, k0.privateKey, GROUP, k1.publicKey, { kem });
    expect(bytes(opened)).toEqual(bytes(k1.privateKey));
  });

  it("refuses a hybrid K1 under an X25519 K0, before any KEM call", async () => {
    const k1 = await generateGroup({ algorithm: H, kem });
    const k0 = await generateGroup();
    const watched: HybridKem = {
      derivePublicKey: vi.fn(kem.derivePublicKey),
      encapsulate: vi.fn(kem.encapsulate),
      decapsulate: vi.fn(kem.decapsulate),
    };

    await expect(
      sealRecovery(k1.privateKey, k0.publicKey, GROUP, { algorithm: H, kem: watched }),
    ).rejects.toThrow(
      `a ${H} K1 cannot be sealed to a ${SEAL_ALGORITHM} recovery key: breaking the recovery key would reveal K1`,
    );
    expect(watched.derivePublicKey).not.toHaveBeenCalled();
    expect(watched.encapsulate).not.toHaveBeenCalled();
  });

  it("refuses an algorithm it does not speak", async () => {
    const [k1, k0] = await Promise.all([generateGroup(), generateGroup()]);
    await expect(
      sealRecovery(k1.privateKey, k0.publicKey, GROUP, { algorithm: "rsa" as SealAlgorithm }),
    ).rejects.toThrow(VaultError);
  });

  it("opens a raw-bytes entry as the K0 algorithm it is told", async () => {
    const [k1, k0] = await Promise.all([
      generateGroup({ algorithm: H, kem }),
      generateGroup({ algorithm: H, kem }),
    ]);
    const entry = await sealRecovery(k1.privateKey, k0.publicKey, GROUP, { algorithm: H, kem });
    const raw = base64Decode(entry.slice(H.length + 1));

    const opened = await openRecovery(raw, k0.privateKey, GROUP, k1.publicKey, {
      algorithm: H,
      kem,
    });
    expect(bytes(opened)).toEqual(bytes(k1.privateKey));
  });

  it("refuses a hybrid entry presented against another generation's public half", async () => {
    const [k1, next, k0] = await Promise.all([
      generateGroup({ algorithm: H, kem }),
      generateGroup({ algorithm: H, kem }),
      generateGroup({ algorithm: H, kem }),
    ]);
    const entry = await sealRecovery(k1.privateKey, k0.publicKey, GROUP, { algorithm: H, kem });

    await expect(
      openRecovery(entry, k0.privateKey, GROUP, next.publicKey, { kem }),
    ).rejects.toBeInstanceOf(VaultDecryptionError);
  });

  it("refuses an X25519 K1's half presented as a hybrid generation", async () => {
    // Sealed under the hybrid generation's binding, but the plaintext is some
    // other 32 bytes: the derived X-Wing key does not match, so it is refused.
    const [k1, k0, impostor] = await Promise.all([
      generateGroup({ algorithm: H, kem }),
      generateGroup({ algorithm: H, kem }),
      generateGroup(),
    ]);
    const forged = await seal(
      impostor.privateKey,
      k0.publicKey,
      recoveryAssociatedData(GROUP, k1.publicKey),
      { kem },
    );
    await expect(
      openRecovery(forged, k0.privateKey, GROUP, k1.publicKey, { kem }),
    ).rejects.toBeInstanceOf(VaultDecryptionError);
  });
});
