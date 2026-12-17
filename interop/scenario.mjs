/**
 * One scenario, run on both sides of the interop check: Node 24 and workerd.
 *
 * `produce` is what a tenant and the control plane do: mint an X-Wing group and
 * an X25519 group, wrap each under one API key, seal a field to each and write a
 * version 2 bundle. `consume` is what a relay does with bytes it did not write:
 * read the bundle, unwrap each group with the API key and open each field with
 * the group's own algorithm. Each side produces and the other consumes, so a
 * disagreement between the two runtimes fails here rather than on somebody's
 * first relayed call.
 *
 * Imports the built package, never src, because dist is what ships.
 */

import {
  base64Decode,
  base64Encode,
  buildBucket,
  fieldAssociatedData,
  findBucketEntry,
  generateApiKey,
  generateGroup,
  HYBRID_SEAL_ALGORITHM,
  layout,
  open,
  parseKey,
  readBundle,
  SEAL_ALGORITHM,
  seal,
  unwrap,
  writeBundleWithChecksum,
} from "../dist/index.js";

const TENANT = "interop-tenant";
const FIELD = "api_key";
const GROUPS = [
  {
    groupId: "11111111-2222-4333-8444-555555555555",
    connectionId: "00000001-2222-4333-8444-555500000010",
    algorithm: SEAL_ALGORITHM,
  },
  {
    groupId: "99999999-8888-4777-8666-555555555555",
    connectionId: "00000002-2222-4333-8444-555500000020",
    algorithm: HYBRID_SEAL_ALGORITHM,
  },
];

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Seal and bundle one field per group. Returns everything a consumer is given. */
export async function produce(label) {
  const apiKey = generateApiKey("test");
  const groups = [];
  const connections = [];
  const expected = {};
  for (const spec of GROUPS) {
    const pair = await generateGroup({ algorithm: spec.algorithm });
    const bucket = await buildBucket(pair.privateKey, [apiKey.bytes], TENANT, spec.groupId);
    groups.push({ groupId: spec.groupId, publicKey: pair.publicKey, generation: 1, bucket });
    const plaintext = `${label} sealed this for ${spec.algorithm}`;
    expected[spec.connectionId] = plaintext;
    const aad = fieldAssociatedData(layout.parseUuid(spec.connectionId), FIELD);
    connections.push({
      connectionId: spec.connectionId,
      groupId: spec.groupId,
      target: "https://api.example.test",
      visible: { provider: "interop" },
      sealed: { [FIELD]: await seal(encoder.encode(plaintext), pair.publicKey, aad) },
    });
  }
  const bundle = await writeBundleWithChecksum({
    header: { version: layout.BUNDLE_VERSION_HYBRID, generation: 1n, builtAt: 1_700_000_000_000n },
    groups,
    connections,
    filters: [],
  });
  return { label, apiKey: apiKey.display, bundle: base64Encode(bundle), expected };
}

function fail(message) {
  throw new Error(message);
}

/** Open every field of a peer's bundle. Throws on the first disagreement. */
export async function consume(peer) {
  const parsed = parseKey(peer.apiKey);
  if (!parsed.ok) fail(`peer's API key does not parse: ${parsed.message}`);
  const view = readBundle(base64Decode(peer.bundle));
  if (!(await view.verifyChecksum())) fail("the bundle checksum does not verify");

  const opened = {};
  for (const spec of GROUPS) {
    const record = view.lookup(spec.connectionId) ?? fail(`no connection ${spec.connectionId}`);
    const group = view.group(record.groupIndex) ?? fail("connection names a missing group");
    if (group.algorithm() !== spec.algorithm) {
      fail(`group ${spec.groupId} is ${group.algorithm()}, expected ${spec.algorithm}`);
    }
    const keyGroup = {
      groupId: group.groupId(),
      publicKey: group.publicKey(),
      generation: group.generation(),
      bucket: Array.from({ length: group.bucketSize }, (_, i) => {
        const entry = group.bucketEntry(i);
        return { keyId: entry.keyIdHex(), wrapped: entry.wrapped() };
      }),
    };
    const entry =
      (await findBucketEntry(keyGroup, parsed.bytes, TENANT)) ??
      fail("no bucket entry for the API key");
    const privateKey = await unwrap(entry, parsed.bytes, TENANT, keyGroup.groupId);
    const descriptor = record.field(FIELD) ?? fail("no field");
    const aad = fieldAssociatedData(layout.parseUuid(spec.connectionId), FIELD);
    const plaintext = decoder.decode(
      await open(record.fieldBytes(descriptor), privateKey, aad, { algorithm: group.algorithm() }),
    );
    if (plaintext !== peer.expected[spec.connectionId])
      fail(`${spec.algorithm}: plaintext differs`);

    // A field moved to another slot must still be refused: the AAD travels with the bytes.
    const moved = fieldAssociatedData(layout.parseUuid(spec.connectionId), "other");
    let refused = false;
    try {
      await open(record.fieldBytes(descriptor), privateKey, moved, {
        algorithm: group.algorithm(),
      });
    } catch {
      refused = true;
    }
    if (!refused) fail(`${spec.algorithm}: a field opened under the wrong associated data`);
    opened[spec.algorithm] = plaintext;
  }
  return { consumer: peer.label, opened };
}
