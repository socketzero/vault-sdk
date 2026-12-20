/**
 * `vectors/vault-sdk-v2.json`: the SDK's published known-answer vectors, and
 * `vectors/vault-sdk-v1.json`, the frozen edition before it.
 *
 * Two halves. The current file must be exactly what the independent generator
 * in `published-vectors.fixture.ts` produces, so it cannot drift from the
 * construction it documents; the frozen file must be byte for byte what was
 * published. And the SDK must agree with every entry of both: open every valid
 * envelope, refuse every invalid one with the named error, parse and derive
 * every API key, unwrap every bucket entry, read and open every bundle. The one
 * exception is a frozen entry a later format change superseded, listed with
 * what the SDK now does instead.
 *
 * `VAULT_SDK_WRITE_VECTORS=1` rewrites the current file instead of comparing
 * it; run `npx biome format --write vectors/vault-sdk-v2.json` after.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { deriveKeyIdHex, deriveWrapKey, parseApiKey } from "./api-key.js";
import { readBundle } from "./bundle/reader.js";
import { base64Decode, hexEncode } from "./encoding.js";
import {
  derivePublicKey,
  fieldAssociatedData,
  type OpenOptions,
  open,
  recoveryAssociatedData,
} from "./envelope.js";
import { findBucketEntry, unwrap } from "./group.js";
import { nativeXWingAvailable, nobleHybridKem } from "./hybrid-kem.fixture.js";
import {
  aadBytes,
  buildPublishedVectors,
  FROZEN_VECTORS_FILE,
  PUBLISHED_VECTORS_FILE,
  type PublishedVectors,
} from "./published-vectors.fixture.js";
import {
  asApiKeyBytes,
  asPrivateKey,
  asPublicKey,
  BundleFormatError,
  EnvelopeFormatError,
  HYBRID_SEAL_ALGORITHM,
  type SealAlgorithm,
  UnsupportedBundleVersionError,
  VaultDecryptionError,
} from "./types.js";
import { hex, sha256Hex, VECTORS_DIR } from "./vectors.fixture.js";

const ERRORS = {
  VaultDecryptionError,
  EnvelopeFormatError,
  BundleFormatError,
  UnsupportedBundleVersionError,
} as const;

function errorClass(name: string) {
  const found = ERRORS[name as keyof typeof ERRORS];
  if (found === undefined) throw new Error(`the vectors name an unknown error ${name}`);
  return found;
}

const path = join(VECTORS_DIR, PUBLISHED_VECTORS_FILE);
const built = await buildPublishedVectors();
if (process.env["VAULT_SDK_WRITE_VECTORS"] === "1") {
  writeFileSync(path, `${JSON.stringify(built, null, 2)}\n`);
}
const published = JSON.parse(readFileSync(path, "utf8")) as PublishedVectors;

/** The frozen edition, as published with 0.7.0. Never regenerated. */
const frozenPath = join(VECTORS_DIR, FROZEN_VECTORS_FILE);
const FROZEN_SHA256 = "f2a43f56876212077fcd33bd3e55f96c482f5cdf2b88e2b7667422778ef21d3a";
const frozenText = readFileSync(frozenPath);
const frozen = JSON.parse(frozenText.toString("utf8")) as PublishedVectors;

/**
 * Frozen entries a later format change made untrue. Bundle version 3 exists and
 * shares version 1's layout, so the version 1 golden bundle relabelled as 3
 * now loads, and is refused by its checksum instead (version 1's construction,
 * not version 3's): `vault-sdk-v2.json` carries it as `v1-relabelled-version-3`.
 */
const SUPERSEDED: ReadonlySet<string> = new Set(["v1-version-3"]);

const editions = [
  { file: PUBLISHED_VECTORS_FILE, vectors: published },
  { file: FROZEN_VECTORS_FILE, vectors: frozen },
] as const;

/** Every KEM this runtime can open X-Wing with. */
const kems: readonly OpenOptions[] = [
  { kem: nobleHybridKem },
  ...((await nativeXWingAvailable()) ? [{}] : []),
];

function optionsFor(algorithm: string): readonly OpenOptions[] {
  return algorithm === HYBRID_SEAL_ALGORITHM ? kems : [{}];
}

describe(`vectors/${PUBLISHED_VECTORS_FILE}`, () => {
  it("is exactly what the independent generator produces", () => {
    expect(published).toEqual(built);
    expect(published.format).toBe("socket0/vault-sdk-vectors");
    expect(published.version).toBe(2);
  });

  it("counts", () => {
    expect({
      envelopes: [published.envelopes.valid.length, published.envelopes.invalid.length],
      apiKeys: [published.apiKeys.valid.length, published.apiKeys.invalid.length],
      bucketEntries: [published.bucketEntries.valid.length, published.bucketEntries.invalid.length],
      bundles: [published.bundles.valid.length, published.bundles.invalid.length],
    }).toEqual({ envelopes: [4, 14], apiKeys: [3, 10], bucketEntries: [2, 4], bundles: [3, 13] });
  });
});

describe(`vectors/${FROZEN_VECTORS_FILE}`, () => {
  it("is byte for byte the edition that was published", async () => {
    expect(await sha256Hex(new Uint8Array(frozenText))).toBe(FROZEN_SHA256);
    expect(frozen.version).toBe(1);
  });

  it("lists only superseded entries it actually has", () => {
    const ids = frozen.bundles.invalid.map((vector) => vector.id);
    for (const id of SUPERSEDED) expect(ids).toContain(id);
  });
});

describe.each(editions)(
  "the SDK against the published envelopes ($file)",
  ({ vectors: published }) => {
    it.each(published.envelopes.valid)("opens $id", async (vector) => {
      const privateKey = asPrivateKey(hex(vector.recipientPrivateKey));
      const algorithm = vector.algorithm as SealAlgorithm;
      for (const options of optionsFor(algorithm)) {
        expect(hexEncode(await derivePublicKey(privateKey, { algorithm, ...options }))).toBe(
          vector.recipientPublicKey,
        );
        const plaintext = await open(vector.envelope, privateKey, aadBytes(vector.aad), options);
        expect(hexEncode(plaintext)).toBe(vector.plaintext);
      }
      // The SDK's own AAD builders produce the bytes the spec says.
      const sdkAad =
        vector.aad.kind === "field"
          ? fieldAssociatedData(hex(vector.aad.connectionUuid), vector.aad.fieldName)
          : vector.aad.kind === "recovery"
            ? recoveryAssociatedData(vector.aad.groupId, asPublicKey(hex(vector.aad.k1PublicKey)))
            : expect.unreachable();
      expect(hexEncode(sdkAad)).toBe(vector.aad.hex);
    });

    it.each(published.envelopes.invalid)("refuses $id with $error", async (vector) => {
      const privateKey = asPrivateKey(hex(vector.recipientPrivateKey));
      const tag = vector.envelope.slice(0, vector.envelope.indexOf(":"));
      for (const options of optionsFor(tag)) {
        await expect(
          open(vector.envelope, privateKey, hex(vector.aad.hex), options),
        ).rejects.toBeInstanceOf(errorClass(vector.error));
      }
    });
  },
);

describe.each(editions)(
  "the SDK against the published API keys ($file)",
  ({ vectors: published }) => {
    it.each(published.apiKeys.valid)("parses and derives $id", async (vector) => {
      const parsed = parseApiKey(vector.display);
      if (!parsed.ok) throw new Error(`refused: ${parsed.reason}`);
      expect(hexEncode(parsed.bytes)).toBe(vector.bytes);
      expect(parsed.environment).toBe(vector.environment);
      expect(await deriveKeyIdHex(parsed.bytes, vector.tenantId)).toBe(vector.keyId);
      expect(hexEncode(await deriveWrapKey(parsed.bytes, vector.tenantId))).toBe(vector.wrapKey);
    });

    it.each(published.apiKeys.invalid)("refuses $id as $reason", (vector) => {
      const parsed = parseApiKey(vector.display);
      expect(parsed.ok).toBe(false);
      expect(parsed.ok ? undefined : parsed.reason).toBe(vector.reason);
    });
  },
);

describe.each(editions)(
  "the SDK against the published bucket entries ($file)",
  ({ vectors: published }) => {
    it.each(published.bucketEntries.valid)("unwraps $id", async (vector) => {
      const apiKey = asApiKeyBytes(hex(vector.apiKey));
      const entry = { keyId: vector.keyId, wrapped: hex(vector.wrapped) };
      expect(await deriveKeyIdHex(apiKey, vector.tenantId)).toBe(vector.keyId);
      const privateKey = await unwrap(entry, apiKey, vector.tenantId, vector.groupId);
      expect(hexEncode(privateKey)).toBe(vector.privateKey);
    });

    it.each(published.bucketEntries.invalid)("refuses $id", async (vector) => {
      const entry = { keyId: vector.keyId, wrapped: hex(vector.wrapped) };
      await expect(
        unwrap(entry, asApiKeyBytes(hex(vector.apiKey)), vector.tenantId, vector.groupId),
      ).rejects.toBeInstanceOf(errorClass(vector.error));
    });
  },
);

describe.each(editions)(
  "the SDK against the published bundles ($file)",
  ({ vectors: published }) => {
    it.each(published.bundles.valid)("reads $id and opens every field", async (vector) => {
      const bytes = base64Decode(vector.base64);
      expect(await sha256Hex(new Uint8Array(bytes))).toBe(vector.sha256);
      const view = readBundle(bytes);
      expect(view.header.version).toBe(vector.version);
      expect(await view.verifyChecksum()).toBe(true);
      let opened = 0;
      for (const field of vector.fields) {
        const record = view.lookup(field.connectionId) ?? expect.unreachable();
        const groupView = view.groupById(field.groupId) ?? expect.unreachable();
        const material =
          vector.groups.find((g) => g.groupId === field.groupId) ?? expect.unreachable();
        const bucket = Array.from({ length: groupView.bucketSize }, (_v, i) => {
          const view = groupView.bucketEntry(i) ?? expect.unreachable();
          return { keyId: view.keyIdHex(), wrapped: view.wrapped() };
        });
        const group = {
          groupId: field.groupId,
          publicKey: groupView.publicKey(),
          generation: groupView.generation(),
          bucket,
        };
        for (const apiKeyHex of material.apiKeys) {
          const apiKey = asApiKeyBytes(hex(apiKeyHex));
          const entry =
            (await findBucketEntry(group, apiKey, vector.tenantId)) ?? expect.unreachable();
          const privateKey = await unwrap(entry, apiKey, vector.tenantId, field.groupId);
          expect(hexEncode(privateKey)).toBe(material.privateKey);
          const descriptor = record.field(field.field) ?? expect.unreachable();
          const aad = fieldAssociatedData(hex(field.connectionId.replaceAll("-", "")), field.field);
          for (const options of optionsFor(groupView.algorithm())) {
            const plaintext = await open(record.fieldBytes(descriptor), privateKey, aad, {
              ...options,
              algorithm: groupView.algorithm(),
            });
            expect(hexEncode(plaintext)).toBe(field.plaintext);
          }
          opened += 1;
        }
      }
      expect(opened).toBeGreaterThan(0);
    });

    it.each(published.bundles.invalid)("refuses $id", async (vector) => {
      const bytes = base64Decode(vector.base64);
      if (published === frozen && SUPERSEDED.has(vector.id)) {
        expect(await readBundle(bytes).verifyChecksum()).toBe(false);
      } else if ("error" in vector) {
        expect(() => readBundle(bytes)).toThrow(errorClass(vector.error));
      } else {
        expect(await readBundle(bytes).verifyChecksum()).toBe(vector.checksum);
      }
    });
  },
);
