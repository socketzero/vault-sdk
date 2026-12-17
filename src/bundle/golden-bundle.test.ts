/**
 * The golden version 1 bundle: written by the published 0.6.0, frozen, and
 * compared byte for byte with what this build writes from the same input.
 */

import { describe, expect, it } from "vitest";
import { base64Decode, hexDecode, hexEncode, utf8Decode } from "../encoding.js";
import { fieldAssociatedData, open } from "../envelope.js";
import { findBucketEntry, unwrap } from "../group.js";
import { bundleFromJSON, inspectBundle } from "../inspect.js";
import {
  asApiKeyBytes,
  asPublicKey,
  type BundleInput,
  type ConnectionInput,
  SEAL_ALGORITHM,
} from "../types.js";
import {
  GOLDEN_V1_BUNDLE_BASE64,
  GOLDEN_V1_BUNDLE_SHA256,
  GOLDEN_V1_CONNECTIONS,
  GOLDEN_V1_FILTERS,
  GOLDEN_V1_GROUPS,
  GOLDEN_V1_HEADER,
  GOLDEN_V1_PLAINTEXTS,
  GOLDEN_V1_TENANT_ID,
} from "./golden-bundle.fixture.js";
import { parseUuid } from "./layout.js";
import { readBundle } from "./reader.js";
import { writeBundle, writeBundleWithChecksum } from "./writer.js";

function goldenInput(): BundleInput {
  return {
    header: GOLDEN_V1_HEADER,
    groups: GOLDEN_V1_GROUPS.map((group) => ({
      groupId: group.groupId,
      publicKey: asPublicKey(hexDecode(group.publicKey)),
      generation: group.generation,
      bucket: group.bucket.map((entry) => ({
        keyId: entry.keyId,
        wrapped: base64Decode(entry.wrapped),
      })),
    })),
    connections: GOLDEN_V1_CONNECTIONS.map(
      (connection): ConnectionInput => ({ ...connection, filters: [...connection.filters] }),
    ),
    filters: GOLDEN_V1_FILTERS.map((filter) => ({
      kind: filter.kind,
      args: base64Decode(filter.args),
    })),
  };
}

function golden(): Uint8Array {
  return base64Decode(GOLDEN_V1_BUNDLE_BASE64);
}

describe("the golden version 1 bundle from 0.6.0", () => {
  it("is the bytes the fixture says it is", async () => {
    const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(golden()));
    expect(hexEncode(new Uint8Array(digest))).toBe(GOLDEN_V1_BUNDLE_SHA256);
  });

  it("is what this build writes from the same input, byte for byte", async () => {
    expect(hexEncode(await writeBundleWithChecksum(goldenInput()))).toBe(hexEncode(golden()));
  });

  it("reads, verifies and names X25519 for every group", async () => {
    const view = readBundle(golden());
    expect(view.header.version).toBe(1);
    expect(await view.verifyChecksum()).toBe(true);
    expect(view.connectionCount).toBe(GOLDEN_V1_CONNECTIONS.length);
    for (let index = 0; index < view.groupCount; index += 1) {
      expect(view.group(index)?.algorithm()).toBe(SEAL_ALGORITHM);
    }
  });

  it("opens every field 0.6.0 sealed, through every API key it wrapped", async () => {
    const view = readBundle(golden());
    let opened = 0;
    for (const [index, connection] of GOLDEN_V1_CONNECTIONS.entries()) {
      const record = view.lookup(connection.connectionId);
      const groupView = view.groupById(connection.groupId);
      const material = GOLDEN_V1_GROUPS.find((group) => group.groupId === connection.groupId);
      if (record === undefined || groupView === undefined || material === undefined) {
        throw new Error(`connection ${connection.connectionId} must be in the golden bundle`);
      }
      const input = goldenInput().groups.find((group) => group.groupId === connection.groupId);
      for (const apiKey of material.apiKeys) {
        const key = asApiKeyBytes(hexDecode(apiKey));
        const entry = await findBucketEntry(
          input ?? expect.unreachable(),
          key,
          GOLDEN_V1_TENANT_ID,
        );
        const privateKey = await unwrap(
          entry ?? expect.unreachable(),
          key,
          GOLDEN_V1_TENANT_ID,
          connection.groupId,
        );
        expect(hexEncode(privateKey)).toBe(material.privateKey);
        for (const [name, plaintext] of Object.entries(GOLDEN_V1_PLAINTEXTS[index] ?? {})) {
          const descriptor = record.field(name) ?? expect.unreachable();
          // Raw bytes, as a relay reads them, opened both the 0.6.0 way (no
          // options) and the new way (the group's algorithm).
          const aad = fieldAssociatedData(parseUuid(connection.connectionId), name);
          const bytes = record.fieldBytes(descriptor);
          expect(utf8Decode(await open(bytes, privateKey, aad))).toBe(plaintext);
          expect(
            utf8Decode(await open(bytes, privateKey, aad, { algorithm: groupView.algorithm() })),
          ).toBe(plaintext);
          opened += 1;
        }
      }
    }
    // Two fields under the two-key group, one under the other: 2 * 2 + 1.
    expect(opened).toBe(5);
  });

  it("round-trips through a dump that carries no algorithm field", () => {
    const dump = inspectBundle(readBundle(golden()));
    for (const group of dump.groups) {
      expect(Object.keys(group)).toEqual(["groupId", "publicKey", "generation", "bucket"]);
    }
    const rebuilt = writeBundle(bundleFromJSON(dump));
    // Everything but the checksum, which `writeBundle` leaves zero.
    expect(hexEncode(rebuilt.subarray(64))).toBe(hexEncode(golden().subarray(64)));
  });
});
