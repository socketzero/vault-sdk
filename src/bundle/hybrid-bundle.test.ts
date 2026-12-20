/**
 * Bundle version 2: a group record that names its algorithm and points at its
 * public half in STRS, so a bundle can carry X-Wing groups.
 *
 * The writer's half reads bytes back through a bare `DataView` and the layout
 * constants, not through the reader, so a bug shared by both cannot cancel
 * itself out. The forged-bundle half edits a good bundle's bytes and expects
 * the reader to refuse at load, before any request could reach the result.
 */

import { describe, expect, it } from "vitest";
import { base64Encode } from "../encoding.js";
import { fieldAssociatedData, generateKeyPair, open, seal } from "../envelope.js";
import { nobleHybridKem } from "../hybrid-kem.fixture.js";
import {
  asPublicKey,
  BundleFormatError,
  type BundleInput,
  type ConnectionInput,
  HYBRID_SEAL_ALGORITHM,
  type KeyGroup,
  SEAL_ALGORITHM,
  type SealAlgorithm,
  type SealedEnvelope,
  UnsupportedBundleVersionError,
  VaultDecryptionError,
} from "../types.js";
import {
  BUNDLE_VERSION_HYBRID,
  FIELD_DESCRIPTOR_OFFSET,
  fieldDescriptorOffset,
  GROUP_ALGORITHM,
  GRUP_OFFSET,
  GRUP_V2_KEY_RESERVED_BYTES,
  GRUP_V2_OFFSET,
  grupRecordOffset,
  HEADER_OFFSET,
  parseUuid,
  SECTION_ENTRY_OFFSET,
  SECTION_KIND,
  sectionEntryOffset,
} from "./layout.js";
import { readBundle } from "./reader.js";
import { measureBundle, writeBundle } from "./writer.js";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const H = HYBRID_SEAL_ALGORITHM;
const X = SEAL_ALGORITHM;
const GROUP_X = "11111111-2222-4333-8444-555555555555";
const GROUP_H = "99999999-8888-4777-8666-555555555555";
const KEY_ID = "0123456789abcdef0123456789abcdef";
const CONN_X = "00000001-2222-4333-8444-555500000010";
const CONN_H = "00000002-2222-4333-8444-555500000020";

function bytes(length: number, fill: number): Uint8Array {
  return new Uint8Array(length).fill(fill);
}

/** `plaintextLength + overhead`, so the payload is a plausible envelope. */
function envelope(algorithm: SealAlgorithm, plaintextLength: number, fill = 0x41): SealedEnvelope {
  const overhead = algorithm === H ? 1148 : 60;
  return `${algorithm}:${base64Encode(bytes(plaintextLength + overhead, fill))}`;
}

function group(groupId: string, algorithm: SealAlgorithm, fill = 0x0b): KeyGroup {
  return {
    groupId,
    publicKey: asPublicKey(bytes(algorithm === H ? 1216 : 32, fill)),
    generation: 2,
    bucket: [{ keyId: KEY_ID, wrapped: bytes(60, 0x0c) }],
  };
}

function connection(
  connectionId: string,
  groupId: string,
  sealed: Record<string, SealedEnvelope>,
): ConnectionInput {
  return {
    connectionId,
    groupId,
    target: "https://api.example.test",
    visible: { provider: "example" },
    sealed,
  };
}

/** One X25519 group and one X-Wing group, a connection on each. */
function mixed(version = BUNDLE_VERSION_HYBRID): BundleInput {
  return {
    header: { version, generation: 9n, builtAt: 1_700_000_000_000n },
    groups: [group(GROUP_X, X), group(GROUP_H, H)],
    connections: [
      connection(CONN_X, GROUP_X, { api_key: envelope(X, 16) }),
      connection(CONN_H, GROUP_H, { api_key: envelope(H, 16), secret: envelope(H, 4, 0x42) }),
    ],
    filters: [],
  };
}

// ---------------------------------------------------------------------------
// Read-back helpers: a bare DataView and the layout, never the reader
// ---------------------------------------------------------------------------

function viewOf(buffer: Uint8Array): DataView {
  return new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
}

interface Section {
  readonly offset: number;
  readonly length: number;
}

function section(buffer: Uint8Array, kind: number): Section {
  const view = viewOf(buffer);
  const count = view.getUint32(HEADER_OFFSET.SECTIONS, true);
  for (let i = 0; i < count; i += 1) {
    const at = sectionEntryOffset(i);
    if (view.getUint32(at + SECTION_ENTRY_OFFSET.KIND, true) === kind) {
      return {
        offset: view.getUint32(at + SECTION_ENTRY_OFFSET.OFFSET, true),
        length: view.getUint32(at + SECTION_ENTRY_OFFSET.LENGTH, true),
      };
    }
  }
  throw new Error(`no section ${kind}`);
}

function groupRecord(buffer: Uint8Array, index: number): number {
  return grupRecordOffset(section(buffer, SECTION_KIND.GRUP).offset, index);
}

function connRecord(buffer: Uint8Array, index: number): number {
  return section(buffer, SECTION_KIND.CONN).offset + index * 192;
}

interface GroupKeyFields {
  readonly publicOffset: number;
  readonly publicLength: number;
  readonly algorithm: number;
  readonly reserved: readonly number[];
}

function keyFields(buffer: Uint8Array, index: number): GroupKeyFields {
  const at = groupRecord(buffer, index);
  const view = viewOf(buffer);
  return {
    publicOffset: view.getUint32(at + GRUP_V2_OFFSET.PUBLIC_OFFSET, true),
    publicLength: view.getUint32(at + GRUP_V2_OFFSET.PUBLIC_LENGTH, true),
    algorithm: view.getUint32(at + GRUP_V2_OFFSET.ALGORITHM, true),
    reserved: [
      ...buffer.subarray(
        at + GRUP_V2_OFFSET.KEY_RESERVED,
        at + GRUP_V2_OFFSET.KEY_RESERVED + GRUP_V2_KEY_RESERVED_BYTES,
      ),
    ],
  };
}

function setU32(buffer: Uint8Array, at: number, value: number): void {
  viewOf(buffer).setUint32(at, value, true);
}

// ---------------------------------------------------------------------------
// The writer
// ---------------------------------------------------------------------------

describe("writing version 2", () => {
  it("stamps version 2 in the header", () => {
    const buffer = writeBundle(mixed());
    expect(viewOf(buffer).getUint16(HEADER_OFFSET.VERSION, true)).toBe(2);
  });

  it("points each group at its public half in STRS and names its algorithm", () => {
    const input = mixed();
    const buffer = writeBundle(input);
    const strs = section(buffer, SECTION_KIND.STRS);

    const x = keyFields(buffer, 0);
    expect(x.algorithm).toBe(GROUP_ALGORITHM.X25519);
    expect(x.publicLength).toBe(32);
    const h = keyFields(buffer, 1);
    expect(h.algorithm).toBe(GROUP_ALGORITHM.XWING);
    expect(h.publicLength).toBe(1216);

    input.groups.forEach((expected, index) => {
      const fields = keyFields(buffer, index);
      expect(fields.reserved.every((byte) => byte === 0)).toBe(true);
      expect(fields.publicOffset).toBeGreaterThanOrEqual(strs.offset);
      expect(fields.publicOffset + fields.publicLength).toBeLessThanOrEqual(
        strs.offset + strs.length,
      );
      expect([
        ...buffer.subarray(fields.publicOffset, fields.publicOffset + fields.publicLength),
      ]).toEqual([...expected.publicKey]);
    });
  });

  it("keeps everything else in the group record where version 1 has it", () => {
    const buffer = writeBundle(mixed());
    const at = groupRecord(buffer, 1);
    const view = viewOf(buffer);
    expect(view.getUint32(at + GRUP_OFFSET.GENERATION, true)).toBe(2);
    expect(view.getUint32(at + GRUP_OFFSET.BUCKET_COUNT, true)).toBe(1);
    expect(view.getUint32(at + GRUP_OFFSET.RESERVED, true)).toBe(0);
  });

  it("stores an X-Wing field's payload whole, without its tag", () => {
    const input = mixed();
    const buffer = writeBundle(input);
    const descriptor = fieldDescriptorOffset(connRecord(buffer, 1), 0);
    const view = viewOf(buffer);
    expect(view.getUint32(descriptor + FIELD_DESCRIPTOR_OFFSET.SEALED_LEN, true)).toBe(16 + 1148);
  });

  it("keeps the public half out of every writable slot", () => {
    const buffer = writeBundle(mixed());
    const { publicOffset, publicLength } = keyFields(buffer, 1);
    const view = viewOf(buffer);
    const slots: Array<readonly [number, number]> = [];
    for (const index of [0, 1]) {
      const at = groupRecord(buffer, index) + GRUP_OFFSET.PRIVATE_DESCRIPTOR;
      slots.push([
        view.getUint32(at + FIELD_DESCRIPTOR_OFFSET.STRS_OFFSET, true),
        view.getUint32(at + FIELD_DESCRIPTOR_OFFSET.SEALED_LEN, true),
      ]);
    }
    for (const [start, length] of slots) {
      const disjoint = start + length <= publicOffset || publicOffset + publicLength <= start;
      expect(disjoint).toBe(true);
    }
  });

  it("measures a version 2 bundle exactly", () => {
    expect(measureBundle(mixed())).toBe(writeBundle(mixed()).byteLength);
  });

  it("writes an X25519-only bundle as version 2 when asked", () => {
    const input: BundleInput = {
      ...mixed(),
      groups: [group(GROUP_X, X)],
      connections: [connection(CONN_X, GROUP_X, { api_key: envelope(X, 16) })],
    };
    const buffer = writeBundle(input);
    expect(keyFields(buffer, 0)).toMatchObject({ algorithm: 1, publicLength: 32 });
  });

  it.each([
    ["an X-Wing group", { groups: [group(GROUP_X, X), group(GROUP_H, H)], connections: [] }],
    [
      "an X-Wing envelope, even under an X25519 group",
      {
        groups: [group(GROUP_X, X)],
        connections: [connection(CONN_X, GROUP_X, { api_key: envelope(H, 16) })],
      },
    ],
  ])("refuses %s in version 1", (_label, overrides) => {
    expect(() => writeBundle({ ...mixed(1), ...overrides })).toThrow(RangeError);
  });

  it("refuses an X-Wing group in version 3, which has version 1's group record", () => {
    expect(() => writeBundle(mixed(3))).toThrow(/only bundle version 2 carries/);
  });

  it("says which version would carry an X-Wing group", () => {
    expect(() => writeBundle(mixed(1))).toThrow(/version 2/);
  });

  it.each([
    ["an X25519 envelope under an X-Wing group", GROUP_H, envelope(X, 16)],
    ["an X-Wing envelope under an X25519 group", GROUP_X, envelope(H, 16)],
    [
      "an X-Wing envelope shorter than its overhead",
      GROUP_H,
      `${H}:${base64Encode(bytes(1147, 1))}` as SealedEnvelope,
    ],
    [
      "an X-Wing payload that would pass the X25519 minimum",
      GROUP_H,
      `${H}:${base64Encode(bytes(200, 1))}` as SealedEnvelope,
    ],
  ])("refuses %s", (_label, groupId, sealed) => {
    const input: BundleInput = {
      ...mixed(),
      connections: [connection(CONN_H, groupId, { api_key: sealed })],
    };
    expect(() => writeBundle(input)).toThrow(RangeError);
  });

  it("refuses a version it does not implement", () => {
    expect(() => writeBundle({ ...mixed(), header: { ...mixed().header, version: 4 } })).toThrow(
      /bundle version must be 1, 2 or 3, got 4/,
    );
  });
});

// ---------------------------------------------------------------------------
// The reader
// ---------------------------------------------------------------------------

describe("reading version 2", () => {
  it("reads each group's public half in place and its algorithm", () => {
    const input = mixed();
    const view = readBundle(writeBundle(input));
    expect(view.header.version).toBe(2);

    const x = view.groupById(GROUP_X);
    const h = view.groupById(GROUP_H);
    expect(x?.algorithm()).toBe(X);
    expect(h?.algorithm()).toBe(H);
    expect([...(x?.publicKey() ?? [])]).toEqual([...(input.groups[0] as KeyGroup).publicKey]);
    expect([...(h?.publicKey() ?? [])]).toEqual([...(input.groups[1] as KeyGroup).publicKey]);
    // A view where it lies, not a copy.
    expect(h?.publicKey().buffer).toBe(view.buffer.buffer);
  });

  it("names X25519 for every group of a version 1 bundle", () => {
    const view = readBundle(
      writeBundle({
        ...mixed(1),
        groups: [group(GROUP_X, X)],
        connections: [connection(CONN_X, GROUP_X, { api_key: envelope(X, 16) })],
      }),
    );
    expect(view.group(0)?.algorithm()).toBe(X);
    expect(view.group(0)?.publicKey().byteLength).toBe(32);
  });

  it("opens a real X-Wing field through the group's algorithm, and caches it", async () => {
    const kem = nobleHybridKem;
    const pair = await generateKeyPair({ algorithm: H, kem });
    const plaintext = new TextEncoder().encode("sk_live_post_quantum");
    const aad = fieldAssociatedData(parseUuid(CONN_H), "api_key");
    const sealed = await seal(plaintext, pair.publicKey, aad, { kem });
    const input: BundleInput = {
      ...mixed(),
      groups: [{ ...group(GROUP_H, H), publicKey: pair.publicKey }],
      connections: [connection(CONN_H, GROUP_H, { api_key: sealed })],
    };
    const view = readBundle(writeBundle(input));

    const record = view.lookup(CONN_H);
    const descriptor = record?.field("api_key");
    const groupView = view.group(record?.groupIndex ?? -1);
    if (record === undefined || descriptor === undefined || groupView === undefined) {
      throw new Error("the connection must be found");
    }
    const opened = await open(record.fieldBytes(descriptor), pair.privateKey, aad, {
      algorithm: groupView.algorithm(),
      recipientPublicKey: groupView.publicKey(),
      kem,
    });
    expect(new TextDecoder().decode(opened)).toBe("sk_live_post_quantum");

    // 1148 bytes of overhead leave far more room than the plaintext needs.
    const written = view.writeBack(descriptor, opened);
    expect([...record.fieldBytes(written)]).toEqual([...plaintext]);
  });

  it("refuses a version past 3, listing every version it reads", () => {
    const buffer = writeBundle(mixed());
    viewOf(buffer).setUint16(HEADER_OFFSET.VERSION, 4, true);
    try {
      readBundle(buffer);
      expect.unreachable("version 4 must be refused");
    } catch (error) {
      expect(error).toBeInstanceOf(UnsupportedBundleVersionError);
      const refusal = error as UnsupportedBundleVersionError;
      expect(refusal.found).toBe(4);
      expect(refusal.supported).toBe(3);
      expect(refusal.supportedVersions).toEqual([1, 2, 3]);
    }
  });
});

// ---------------------------------------------------------------------------
// Forged version 2 bundles
// ---------------------------------------------------------------------------

describe("a forged version 2 bundle is refused at load", () => {
  /** A good bundle, and the offset of its X-Wing group record. */
  function forge(): { buffer: Uint8Array; at: number } {
    const buffer = writeBundle(mixed());
    return { buffer, at: groupRecord(buffer, 1) };
  }

  it("accepts the bundle untouched, so the refusals below are not vacuous", () => {
    expect(() => readBundle(forge().buffer)).not.toThrow();
  });

  it("refuses a public half aliasing a still-sealed field's slot", () => {
    // `publicKey()` is handed to `open` as the HKDF salt and printed by tools.
    // Aliasing a field slot would read the field's write-back as the key.
    const { buffer, at } = forge();
    const field = fieldDescriptorOffset(connRecord(buffer, 1), 0);
    const fieldOffset = viewOf(buffer).getUint32(field + FIELD_DESCRIPTOR_OFFSET.STRS_OFFSET, true);
    setU32(buffer, at + GRUP_V2_OFFSET.PUBLIC_OFFSET, fieldOffset);
    expect(() => readBundle(buffer)).toThrow(BundleFormatError);
    expect(() => readBundle(buffer)).toThrow(/public half of group 1 overlaps/);
  });

  it("refuses a public half aliasing a group's private-key scratch", () => {
    const { buffer, at } = forge();
    const scratch = viewOf(buffer).getUint32(
      groupRecord(buffer, 0) + GRUP_OFFSET.PRIVATE_DESCRIPTOR + FIELD_DESCRIPTOR_OFFSET.STRS_OFFSET,
      true,
    );
    const xAt = groupRecord(buffer, 0);
    setU32(buffer, xAt + GRUP_V2_OFFSET.PUBLIC_OFFSET, scratch);
    expect(at).not.toBe(xAt);
    expect(() => readBundle(buffer)).toThrow(/overlaps/);
  });

  it.each([0, 3, 0x80000002])("refuses unknown algorithm code %s", (code) => {
    const { buffer, at } = forge();
    setU32(buffer, at + GRUP_V2_OFFSET.ALGORITHM, code);
    expect(() => readBundle(buffer)).toThrow(BundleFormatError);
    expect(() => readBundle(buffer)).toThrow(/algorithm code/);
  });

  it.each([0, 31, 33, 1215, 1217])("refuses an X-Wing public half of %s bytes", (length) => {
    const { buffer, at } = forge();
    setU32(buffer, at + GRUP_V2_OFFSET.PUBLIC_LENGTH, length);
    expect(() => readBundle(buffer)).toThrow(BundleFormatError);
  });

  it("refuses an X25519 public half of X-Wing length", () => {
    const { buffer } = forge();
    setU32(buffer, groupRecord(buffer, 0) + GRUP_V2_OFFSET.PUBLIC_LENGTH, 1216);
    expect(() => readBundle(buffer)).toThrow(BundleFormatError);
  });

  it("refuses a downgraded algorithm code", () => {
    // An X-Wing group relabelled X25519 would have its fields opened as
    // X25519; the length no longer fits the code, so it never loads.
    const { buffer, at } = forge();
    setU32(buffer, at + GRUP_V2_OFFSET.ALGORITHM, GROUP_ALGORITHM.X25519);
    expect(() => readBundle(buffer)).toThrow(/1216 bytes, but X25519 public halves are 32/);
  });

  it("opens nothing when the downgrade is forged consistently", async () => {
    // Code and length both rewritten: the bundle loads, as any forgery with
    // store access can, but X-Wing bytes opened as X25519 fail the tag.
    const kem = nobleHybridKem;
    const pair = await generateKeyPair({ algorithm: H, kem });
    const aad = fieldAssociatedData(parseUuid(CONN_H), "api_key");
    const sealed = await seal(new TextEncoder().encode("secret"), pair.publicKey, aad, { kem });
    const buffer = writeBundle({
      ...mixed(),
      groups: [{ ...group(GROUP_H, H), publicKey: pair.publicKey }],
      connections: [connection(CONN_H, GROUP_H, { api_key: sealed })],
    });
    const at = groupRecord(buffer, 0);
    setU32(buffer, at + GRUP_V2_OFFSET.ALGORITHM, GROUP_ALGORITHM.X25519);
    setU32(buffer, at + GRUP_V2_OFFSET.PUBLIC_LENGTH, 32);

    const view = readBundle(buffer);
    const groupView = view.group(0);
    const record = view.lookup(CONN_H);
    const descriptor = record?.field("api_key");
    if (groupView === undefined || record === undefined || descriptor === undefined) {
      throw new Error("the forged bundle must still load");
    }
    expect(groupView.algorithm()).toBe(X);
    await expect(
      open(record.fieldBytes(descriptor), pair.privateKey, aad, {
        algorithm: groupView.algorithm(),
      }),
    ).rejects.toThrow(VaultDecryptionError);
  });

  it.each(Array.from({ length: GRUP_V2_KEY_RESERVED_BYTES }, (_unused, index) => index))(
    "refuses a non-zero reserved key byte at +%s",
    (index) => {
      const { buffer, at } = forge();
      buffer[at + GRUP_V2_OFFSET.KEY_RESERVED + index] = 1;
      expect(() => readBundle(buffer)).toThrow(/reserved/);
    },
  );

  it.each([
    ["inside the group records", (buffer: Uint8Array) => groupRecord(buffer, 0)],
    ["inside the connection records", (buffer: Uint8Array) => connRecord(buffer, 0)],
    ["in the header", () => 0],
    [
      "straddling the end of STRS",
      (buffer: Uint8Array) => {
        const strs = section(buffer, SECTION_KIND.STRS);
        return strs.offset + strs.length - 1000;
      },
    ],
    ["past the buffer", (buffer: Uint8Array) => buffer.byteLength],
    ["at the top of the offset range", () => 0xffffffff],
  ])("refuses a public half %s", (_label, offsetOf) => {
    const { buffer, at } = forge();
    setU32(buffer, at + GRUP_V2_OFFSET.PUBLIC_OFFSET, offsetOf(buffer));
    expect(() => readBundle(buffer)).toThrow(/outside the STRS arena/);
  });

  it("refuses a version 2 group when the bundle has no STRS section", () => {
    const { buffer } = forge();
    const view = viewOf(buffer);
    const count = view.getUint32(HEADER_OFFSET.SECTIONS, true);
    for (let i = 0; i < count; i += 1) {
      const entry = sectionEntryOffset(i);
      if (view.getUint32(entry + SECTION_ENTRY_OFFSET.KIND, true) === SECTION_KIND.STRS) {
        // Renamed to a kind the reader skips: the arena is no longer declared.
        view.setUint32(entry + SECTION_ENTRY_OFFSET.KIND, 0x5a5a5a5a, true);
      }
    }
    expect(() => readBundle(buffer)).toThrow(/outside the STRS arena/);
  });

  it("does not read the inline public-key bytes of a version 2 record", () => {
    // Version 1's inline key and version 2's pointer share bytes 16..48. A
    // reader that mixed them up would misread a valid bundle; this one is valid.
    const buffer = writeBundle(mixed());
    const view = readBundle(buffer);
    expect(view.group(1)?.publicKey().byteLength).toBe(1216);
    expect(view.group(0)?.publicKey().byteLength).toBe(32);
  });

  it("refuses a field slot that a version 2 public half sits inside", () => {
    // The reverse aliasing: the field's descriptor moved onto the public half.
    const { buffer, at } = forge();
    const publicOffset = viewOf(buffer).getUint32(at + GRUP_V2_OFFSET.PUBLIC_OFFSET, true);
    const field = fieldDescriptorOffset(connRecord(buffer, 0), 0);
    setU32(buffer, field + FIELD_DESCRIPTOR_OFFSET.STRS_OFFSET, publicOffset);
    expect(() => readBundle(buffer)).toThrow(/overlaps/);
  });
});
