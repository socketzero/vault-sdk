/**
 * Property tests (fast-check): the invariants the example-based suites state
 * once, checked over generated inputs.
 *
 * - seal → open is the identity, for X25519 and for X-Wing;
 * - one flipped bit anywhere in an envelope payload, or anywhere in a bundle,
 *   is refused — never opened, never read as a valid bundle;
 * - parse(serialize(x)) == x for the API key display form, the envelope form
 *   and the bundle (through its JSON dump);
 * - a version the reader does not implement is refused, whatever its value.
 *
 * Seeds are random per run; a failure prints the seed and the shrunk
 * counterexample, which reproduce it with `{ seed, path }`.
 */

import fc from "fast-check";
import { beforeAll, describe, expect, it } from "vitest";
import { parseApiKey } from "./api-key.js";
import { GOLDEN_V1_BUNDLE_BASE64 } from "./bundle/golden-bundle.fixture.js";
import { HEADER_BYTES, HEADER_OFFSET } from "./bundle/layout.js";
import { readBundle } from "./bundle/reader.js";
import { writeBundle, writeBundleWithChecksum } from "./bundle/writer.js";
import { base64Decode, base64Encode } from "./encoding.js";
import {
  fieldAssociatedData,
  formatEnvelope,
  generateKeyPair,
  open,
  parseEnvelope,
  seal,
} from "./envelope.js";
import { wrap } from "./group.js";
import { nativeXWingAvailable, nobleHybridKem } from "./hybrid-kem.fixture.js";
import type { HybridKem } from "./hybrid-kem.js";
import { bundleFromJSON, inspectBundle } from "./inspect.js";
import {
  type ApiKeyEnvironment,
  asApiKeyBytes,
  asPublicKey,
  type BundleInput,
  EnvelopeFormatError,
  type GroupKeyPair,
  HYBRID_SEAL_ALGORITHM,
  type KeyGroup,
  SEAL_ALGORITHM,
  SEAL_ALGORITHMS,
  type SealAlgorithm,
  type SealedEnvelope,
  UnsupportedBundleVersionError,
  VaultDecryptionError,
} from "./types.js";

const uuid = fc.uuid().map((id) => id.toLowerCase());
const uuidBytes = fc.uint8Array({ minLength: 16, maxLength: 16 });
const fieldName = fc.string({ minLength: 0, maxLength: 24 });
const plaintext = fc.uint8Array({ minLength: 0, maxLength: 512 });

function flipBit(bytes: Uint8Array, bit: number): Uint8Array {
  const copy = new Uint8Array(bytes);
  copy[bit >> 3] = (copy[bit >> 3] ?? 0) ^ (1 << (bit & 7));
  return copy;
}

const xwing = await nativeXWingAvailable();

interface Sealer {
  readonly name: string;
  readonly algorithm: SealAlgorithm;
  readonly runs: number;
  readonly options: { readonly kem?: HybridKem };
}

/** Every way this runtime can seal: X25519, X-Wing via noble, native X-Wing if present. */
const sealers: Sealer[] = [
  { name: "X25519", algorithm: SEAL_ALGORITHM, runs: 100, options: {} },
  {
    name: "X-Wing (noble KEM)",
    algorithm: HYBRID_SEAL_ALGORITHM,
    runs: 25,
    options: { kem: nobleHybridKem },
  },
];
if (xwing) {
  sealers.push({
    name: "X-Wing (native)",
    algorithm: HYBRID_SEAL_ALGORITHM,
    runs: 25,
    options: {},
  });
}

describe.each(sealers)("envelopes: $name", ({ algorithm, runs, options }) => {
  let pair: GroupKeyPair;
  beforeAll(async () => {
    pair = await generateKeyPair({ algorithm, ...options });
  });

  it("seal → open returns the plaintext, for any value, connection and field", async () => {
    await fc.assert(
      fc.asyncProperty(plaintext, uuidBytes, fieldName, async (value, connection, name) => {
        const aad = fieldAssociatedData(connection, name);
        const envelope = await seal(value, pair.publicKey, aad, options);
        expect(envelope.startsWith(`${algorithm}:`)).toBe(true);
        expect(await open(envelope, pair.privateKey, aad, options)).toEqual(value);
      }),
      { numRuns: runs },
    );
  });

  it("refuses an envelope with any single bit of its payload flipped", async () => {
    const aad = fieldAssociatedData(new Uint8Array(16), "password");
    const sealed = base64Decode(
      parseEnvelopeBase64(await seal(new Uint8Array([1, 2, 3, 4]), pair.publicKey, aad, options)),
    );
    await fc.assert(
      fc.asyncProperty(fc.nat({ max: sealed.length * 8 - 1 }), async (bit) => {
        const tampered = formatEnvelope(flipBit(sealed, bit), algorithm);
        await expect(open(tampered, pair.privateKey, aad, options)).rejects.toBeInstanceOf(
          VaultDecryptionError,
        );
      }),
      { numRuns: runs },
    );
  });
});

function parseEnvelopeBase64(envelope: SealedEnvelope): string {
  return envelope.slice(envelope.indexOf(":") + 1);
}

describe("the envelope display form", () => {
  it("parse(format(payload)) splits exactly the bytes it was given", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...SEAL_ALGORITHMS),
        fc.uint8Array({ minLength: 0, maxLength: 256 }),
        (algorithm, tail) => {
          const overhead = algorithm === SEAL_ALGORITHM ? 60 : 1148;
          const payload = new Uint8Array(overhead + tail.length);
          payload.set(tail, overhead);
          payload[0] = 0x42;
          const parts = parseEnvelope(formatEnvelope(payload, algorithm));
          expect(parts.algorithm).toBe(algorithm);
          expect(
            new Uint8Array([...parts.encapsulation, ...parts.nonce, ...parts.ciphertextAndTag]),
          ).toEqual(payload);
        },
      ),
    );
  });

  it("refuses any algorithm tag it does not speak", () => {
    fc.assert(
      fc.property(
        fc.string({ maxLength: 40 }).filter((tag) => !tag.includes(":")),
        (tag) => {
          fc.pre(!(SEAL_ALGORITHMS as readonly string[]).includes(tag));
          expect(() => parseEnvelope(`${tag}:${base64Encode(new Uint8Array(60))}`)).toThrow(
            EnvelopeFormatError,
          );
        },
      ),
    );
  });
});

// ---------------------------------------------------------------------------
// API key display form, from the README's spec rather than the SDK's encoder
// ---------------------------------------------------------------------------

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

function base62(bytes: Uint8Array, width: number): string {
  let n = bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
  let out = "";
  while (n > 0n) {
    out = BASE62[Number(n % 62n)] + out;
    n /= 62n;
  }
  return out.padStart(width, "0");
}

function crc32(bytes: Uint8Array): Uint8Array {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let k = 0; k < 8; k += 1) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  crc = (crc ^ 0xffffffff) >>> 0;
  return new Uint8Array([crc >>> 24, (crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff]);
}

function display(bytes: Uint8Array, environment: ApiKeyEnvironment): string {
  return `sk0_${environment}_${base62(bytes, 43)}_${base62(crc32(bytes), 6)}`;
}

describe("the API key display form", () => {
  const environment = fc.constantFrom<ApiKeyEnvironment>("live", "test");
  const keyBytes = fc.uint8Array({ minLength: 32, maxLength: 32 });

  it("parse(display(bytes)) returns the same bytes and environment", () => {
    fc.assert(
      fc.property(keyBytes, environment, (bytes, env) => {
        const text = display(bytes, env);
        expect(text).toHaveLength(59);
        const parsed = parseApiKey(text);
        if (!parsed.ok) throw new Error(`refused: ${parsed.reason}`);
        expect(parsed.bytes).toEqual(asApiKeyBytes(bytes));
        expect(parsed.environment).toBe(env);
        expect(parsed.display).toBe(text);
      }),
      { numRuns: 500 },
    );
  });

  it("refuses a display with any one character changed", () => {
    fc.assert(
      fc.property(
        keyBytes,
        environment,
        fc.nat({ max: 58 }),
        fc.constantFrom(...`${BASE62}_-`),
        (bytes, env, at, replacement) => {
          const text = display(bytes, env);
          fc.pre(text[at] !== replacement);
          const changed = text.slice(0, at) + replacement + text.slice(at + 1);
          expect(parseApiKey(changed).ok).toBe(false);
        },
      ),
      { numRuns: 500 },
    );
  });
});

// ---------------------------------------------------------------------------
// Bundles
// ---------------------------------------------------------------------------

const keyId = fc
  .uint8Array({ minLength: 16, maxLength: 16 })
  .map((b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""));

const group: fc.Arbitrary<KeyGroup> = fc
  .record({
    groupId: uuid,
    publicKey: fc.uint8Array({ minLength: 32, maxLength: 32 }),
    generation: fc.nat({ max: 0xffffffff }),
    bucket: fc.uniqueArray(
      fc.record({ keyId, wrapped: fc.uint8Array({ minLength: 60, maxLength: 60 }) }),
      { minLength: 1, maxLength: 3, selector: (entry) => entry.keyId },
    ),
  })
  .map((g) => ({ ...g, publicKey: asPublicKey(g.publicKey) }));

const safeKey = fc.string({ minLength: 1, maxLength: 12 }).filter((k) => k !== "__proto__");
const visibleValue = fc.oneof(
  fc.string({ maxLength: 20 }),
  fc.boolean(),
  fc.double({ noNaN: true, noDefaultInfinity: true }),
);
const envelope = fc
  .uint8Array({ minLength: 0, maxLength: 64 })
  .map((tail) => formatEnvelope(new Uint8Array([...new Uint8Array(60).fill(7), ...tail])));

const bundleInput: fc.Arbitrary<BundleInput> = fc
  .record({
    groups: fc.uniqueArray(group, { minLength: 1, maxLength: 3, selector: (g) => g.groupId }),
    filters: fc.array(
      fc.record({
        kind: fc.nat({ max: 0xffffffff }),
        args: fc.uint8Array({ maxLength: 16 }),
      }),
      { maxLength: 3 },
    ),
    connections: fc.uniqueArray(
      fc.record({
        connectionId: uuid,
        groupPick: fc.nat(),
        target: fc.string({ maxLength: 40 }),
        visible: fc.dictionary(safeKey, visibleValue, { maxKeys: 4 }),
        sealed: fc.dictionary(safeKey, envelope, { maxKeys: 3 }),
        filterPicks: fc.array(fc.nat(), { maxLength: 3 }),
        // 0 is the format's encoding of null (layout EXPIRES_AT), so 1 is the earliest instant.
        expiresAt: fc.option(fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER })),
      }),
      { maxLength: 6, selector: (c) => c.connectionId },
    ),
    generation: fc.bigInt({ min: 0n, max: 2n ** 64n - 1n }),
    builtAt: fc.bigInt({ min: 0n, max: 2n ** 64n - 1n }),
  })
  .map(
    ({ groups, filters, connections, generation, builtAt }): BundleInput => ({
      header: { version: 1, generation, builtAt },
      groups,
      filters,
      connections: connections.map((c) => ({
        connectionId: c.connectionId,
        groupId: groups[c.groupPick % groups.length]?.groupId ?? "",
        target: c.target,
        visible: c.visible,
        sealed: c.sealed,
        filters: filters.length === 0 ? [] : c.filterPicks.map((p) => p % filters.length),
        expiresAt: c.expiresAt,
      })),
    }),
  );

describe("bundles", () => {
  it("write → read → dump → write is byte-identical, and every record reads back as written", () => {
    fc.assert(
      fc.property(bundleInput, (input) => {
        const bytes = writeBundle(input);
        const view = readBundle(bytes);
        expect(writeBundle(bundleFromJSON(inspectBundle(view)))).toEqual(bytes);
        expect(view.connectionCount).toBe(input.connections.length);
        for (const connection of input.connections) {
          const record = view.lookup(connection.connectionId);
          if (record === undefined) throw new Error(`${connection.connectionId} not found`);
          expect(record.target()).toBe(connection.target);
          expect(record.expiresAt()).toBe(connection.expiresAt ?? null);
          expect([...record.filterIndices()]).toEqual([...(connection.filters ?? [])]);
          expect([...record.visibleKeys()].sort()).toEqual(Object.keys(connection.visible).sort());
          for (const [name, value] of Object.entries(connection.visible)) {
            expect(Object.is(record.visible(name), value), name).toBe(true);
          }
          expect([...record.fieldNames()].sort()).toEqual(Object.keys(connection.sealed).sort());
          for (const [name, sealed] of Object.entries(connection.sealed)) {
            const descriptor = record.field(name) ?? expect.unreachable();
            expect(record.fieldBytes(descriptor)).toEqual(
              base64Decode(parseEnvelopeBase64(sealed)),
            );
          }
        }
      }),
      { numRuns: 150 },
    );
  });

  let v1: Uint8Array;
  let v2: Uint8Array;
  let v3: Uint8Array;
  beforeAll(async () => {
    v1 = base64Decode(GOLDEN_V1_BUNDLE_BASE64);
    const tenant = "tnt_properties";
    const groupId = "0c0ffee0-0000-4000-8000-000000000002";
    const pair = await generateKeyPair({ algorithm: HYBRID_SEAL_ALGORITHM, kem: nobleHybridKem });
    const apiKey = asApiKeyBytes(new Uint8Array(32).fill(9));
    const connectionId = "018f0000-0000-7000-8000-0000000000b2";
    const sealed = await seal(
      new TextEncoder().encode("v2 secret"),
      pair.publicKey,
      fieldAssociatedData(new Uint8Array(16), "token"),
      { kem: nobleHybridKem },
    );
    const body = {
      groups: [
        {
          groupId,
          publicKey: pair.publicKey,
          generation: 1,
          bucket: [await wrap(pair.privateKey, apiKey, tenant, groupId)],
        },
      ],
      connections: [
        {
          connectionId,
          groupId,
          target: "https://api.example.test",
          visible: {},
          sealed: { token: sealed },
        },
      ],
      filters: [],
    };
    v2 = await writeBundleWithChecksum({
      header: { version: 2, generation: 7n, builtAt: 1766000000000n },
      ...body,
    });
    // Version 3 carries X25519 groups only. No version given: the writer's
    // default, which is 3.
    const x25519 = await generateKeyPair();
    v3 = await writeBundleWithChecksum({
      header: { generation: 7n, builtAt: 1766000000000n },
      groups: [
        {
          groupId,
          publicKey: x25519.publicKey,
          generation: 1,
          bucket: [await wrap(x25519.privateKey, apiKey, tenant, groupId)],
        },
      ],
      connections: [
        {
          connectionId,
          groupId,
          target: "https://api.example.test",
          visible: {},
          sealed: {
            token: await seal(
              new TextEncoder().encode("v3 secret"),
              x25519.publicKey,
              fieldAssociatedData(new Uint8Array(16), "token"),
            ),
          },
        },
      ],
      filters: [],
    });
  });

  async function refused(bytes: Uint8Array): Promise<boolean> {
    try {
      return !(await readBundle(bytes).verifyChecksum());
    } catch {
      return true;
    }
  }

  /**
   * Versions 1 and 2 checksum everything *after* the 64-byte header, and the
   * reader validates every other header field, but nothing covers `generation`
   * (bytes 12-19) or `builtAt` (24-31): a flipped bit there loads as a valid
   * bundle. Version 3 closes this by covering the header too. The gap is kept,
   * and pinned below, for the two versions that have it.
   */
  const UNCOVERED_HEADER_BYTES = [
    ...Array.from({ length: 8 }, (_v, i) => HEADER_OFFSET.GENERATION + i),
    ...Array.from({ length: 8 }, (_v, i) => HEADER_OFFSET.BUILT_AT + i),
  ];
  const HEADER_BITS = HEADER_BYTES * 8;

  it("writes version 3 when no version is given", () => {
    expect(readBundle(v3).header.version).toBe(3);
  });

  it.each([
    ["version 1 (golden, 0.6.0)", () => v1, UNCOVERED_HEADER_BYTES],
    ["version 2 (X-Wing)", () => v2, UNCOVERED_HEADER_BYTES],
    ["version 3 (header covered)", () => v3, []],
  ])("refuses a %s bundle with any single bit flipped", async (_name, bundle, uncovered) => {
    const bytes = bundle();
    expect(await refused(bytes)).toBe(false);
    await fc.assert(
      fc.asyncProperty(fc.nat({ max: bytes.length * 8 - 1 }), async (bit) => {
        fc.pre(!uncovered.includes(bit >> 3));
        expect(await refused(flipBit(bytes, bit)), `bit ${bit}`).toBe(true);
      }),
      { numRuns: 300 },
    );
  });

  it.each([
    ["version 1", () => v1],
    ["version 2", () => v2],
  ])(
    "KNOWN GAP (%s only): a flipped bit in generation or builtAt is not detected",
    async (_name, bundle) => {
      const undetected: number[] = [];
      for (let bit = 0; bit < HEADER_BITS; bit += 1) {
        if (!(await refused(flipBit(bundle(), bit)))) undetected.push(bit >> 3);
      }
      expect([...new Set(undetected)]).toEqual(UNCOVERED_HEADER_BYTES);
    },
  );

  it("refuses a version 3 bundle with any one of its 512 header bits flipped", async () => {
    const undetected: number[] = [];
    for (let bit = 0; bit < HEADER_BITS; bit += 1) {
      if (!(await refused(flipBit(v3, bit)))) undetected.push(bit);
    }
    expect(undetected).toEqual([]);
  });

  it("refuses every header version but 1, 2 and 3, before anything else is read", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 0xffff }), (version) => {
        fc.pre(version !== 1 && version !== 2 && version !== 3);
        const bytes = new Uint8Array(v1);
        new DataView(bytes.buffer).setUint16(HEADER_OFFSET.VERSION, version, true);
        expect(() => readBundle(bytes)).toThrow(UnsupportedBundleVersionError);
      }),
      { numRuns: 300 },
    );
  });
});
