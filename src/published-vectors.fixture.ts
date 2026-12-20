/**
 * The generator of `vectors/vault-sdk-v2.json`: the SDK's own known-answer
 * vectors, published so another implementation of the vault formats can test
 * itself against this one. `vault-sdk-v1.json` is the frozen previous edition,
 * written by this generator before bundle version 3 existed.
 *
 * Independent of the code it checks, except the version 2 bundle layout (see
 * below). Nothing here imports `envelope.ts`, `group.ts`, `api-key.ts` or
 * `encoding.ts` directly: X25519, HKDF and AES-GCM are the
 * bare Web Crypto calls in `vectors.fixture.ts`, X-Wing is noble's derandomised
 * encapsulation (`golden-envelope.fixture.ts`), and the associated data, base64,
 * base62 and CRC-32 are written out below from the README's definitions. The
 * bundles are the frozen 0.6.0 version 1 golden bundle; the same bundle as
 * version 3, its checksum computed here with bare Web Crypto from the README's
 * construction (version 3 lays out its body exactly as version 1, so this one
 * is independent too); and a version 2 bundle the SDK's writer lays out around
 * independently computed envelopes and bucket entries. That writer imports
 * `encoding.ts` and `envelope.ts`, so the v2 layout itself is not an
 * independent vector.
 *
 * The expected outcome of every negative vector is declared here, not
 * observed: `published-vectors.test.ts` checks the SDK against it.
 *
 * Regenerate with `VAULT_SDK_WRITE_VECTORS=1 npx vitest run src/published-vectors.test.ts`.
 */

import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import {
  GOLDEN_V1_BUNDLE_BASE64,
  GOLDEN_V1_BUNDLE_SHA256,
  GOLDEN_V1_CONNECTIONS,
  GOLDEN_V1_GROUPS,
  GOLDEN_V1_PLAINTEXTS,
  GOLDEN_V1_TENANT_ID,
} from "./bundle/golden-bundle.fixture.js";
import { writeBundleWithChecksum } from "./bundle/writer.js";
import {
  computeGoldenEnvelope,
  GOLDEN,
  goldenAssociatedData,
  goldenPublicKey,
} from "./golden-envelope.fixture.js";
import { asPublicKey, type SealedEnvelope } from "./types.js";
import {
  hex,
  sha256Hex,
  toHex,
  webCryptoAesGcm,
  webCryptoHkdf,
  webCryptoX25519,
} from "./vectors.fixture.js";

export const PUBLISHED_VECTORS_FILE = "vault-sdk-v2.json";
/** The previous edition: frozen, still checked, never regenerated. */
export const FROZEN_VECTORS_FILE = "vault-sdk-v1.json";

const utf8 = (text: string) => new TextEncoder().encode(text);

function concat(...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

function b64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function unb64(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

function uuidBytes(id: string): Uint8Array<ArrayBuffer> {
  return hex(id.replaceAll("-", ""));
}

function flip(bytes: Uint8Array, byte: number, mask = 0x01): Uint8Array<ArrayBuffer> {
  const copy = concat(bytes);
  copy[byte] = (copy[byte] ?? 0) ^ mask;
  return copy;
}

/** `AAD(a, b, ...)`: each component as u32be(len) || bytes, strings as UTF-8. */
function aad(...components: readonly (string | Uint8Array)[]): Uint8Array<ArrayBuffer> {
  return concat(
    ...components.flatMap((c) => {
      const bytes = typeof c === "string" ? utf8(c) : c;
      const length = new Uint8Array(4);
      new DataView(length.buffer).setUint32(0, bytes.length, false);
      return [length, bytes];
    }),
  );
}

type AadSpec =
  | { readonly kind: "field"; readonly connectionUuid: string; readonly fieldName: string }
  | { readonly kind: "bucket"; readonly groupId: string; readonly keyId: string }
  | { readonly kind: "recovery"; readonly groupId: string; readonly k1PublicKey: string };

/** The AAD a spec names, built from the README's definition. */
export function aadBytes(spec: AadSpec): Uint8Array<ArrayBuffer> {
  if (spec.kind === "field") return aad(hex(spec.connectionUuid), spec.fieldName);
  if (spec.kind === "bucket") return aad(spec.groupId, spec.keyId);
  return aad(spec.groupId, "recovery", hex(spec.k1PublicKey));
}

const X25519_BASE_POINT = concat(new Uint8Array([9]), new Uint8Array(31));

async function x25519Public(scalar: Uint8Array): Promise<Uint8Array> {
  return webCryptoX25519(scalar, X25519_BASE_POINT);
}

/** 32 bytes counting up from `start`, mod 256. */
function counting(start: number, length = 32): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length }, (_v, i) => (start + i) & 0xff);
}

// ---------------------------------------------------------------------------
// Envelopes
// ---------------------------------------------------------------------------

interface X25519EnvelopeSpec {
  readonly id: string;
  readonly recipientPrivateKey: Uint8Array;
  readonly ephemeralPrivateKey: Uint8Array;
  readonly nonce: Uint8Array;
  readonly plaintext: Uint8Array;
  readonly aad: AadSpec;
}

async function x25519Envelope(spec: X25519EnvelopeSpec) {
  const recipientPublicKey = await x25519Public(spec.recipientPrivateKey);
  const ephemeralPublicKey = await x25519Public(spec.ephemeralPrivateKey);
  const sharedSecret = await webCryptoX25519(spec.ephemeralPrivateKey, recipientPublicKey);
  const contentKey = await webCryptoHkdf(
    sharedSecret,
    concat(ephemeralPublicKey, recipientPublicKey),
    utf8("socket0/v1"),
    32,
  );
  const associated = aadBytes(spec.aad);
  const sealed = await webCryptoAesGcm(
    "encrypt",
    contentKey,
    spec.nonce,
    associated,
    spec.plaintext,
  );
  const payload = concat(ephemeralPublicKey, spec.nonce, sealed);
  return {
    id: spec.id,
    algorithm: "x25519-hkdf-aesgcm",
    recipientPrivateKey: toHex(spec.recipientPrivateKey),
    recipientPublicKey: toHex(recipientPublicKey),
    aad: { ...spec.aad, hex: toHex(associated) },
    plaintext: toHex(spec.plaintext),
    envelope: `x25519-hkdf-aesgcm:${b64(payload)}`,
    intermediate: {
      ephemeralPrivateKey: toHex(spec.ephemeralPrivateKey),
      ephemeralPublicKey: toHex(ephemeralPublicKey),
      sharedSecret: toHex(sharedSecret),
      contentKey: toHex(contentKey),
      nonce: toHex(spec.nonce),
    },
  };
}

async function xwingEnvelope() {
  const publicKey = goldenPublicKey();
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey, GOLDEN.eseed);
  const contentKey = await webCryptoHkdf(
    sharedSecret,
    concat(cipherText, publicKey),
    utf8("socket0/v2"),
    32,
  );
  const associated = goldenAssociatedData();
  return {
    id: "xwing-field",
    algorithm: "xwing-hkdf-aesgcm",
    recipientPrivateKey: toHex(GOLDEN.seed),
    recipientPublicKey: toHex(publicKey),
    aad: {
      kind: "field" as const,
      connectionUuid: toHex(GOLDEN.connectionUuid),
      fieldName: GOLDEN.fieldName,
      hex: toHex(associated),
    },
    plaintext: toHex(GOLDEN.plaintext),
    envelope: await computeGoldenEnvelope(),
    intermediate: {
      eseed: toHex(GOLDEN.eseed),
      kemCiphertext: toHex(cipherText),
      sharedSecret: toHex(sharedSecret),
      contentKey: toHex(contentKey),
      nonce: toHex(GOLDEN.nonce),
    },
  };
}

/** Swap an envelope's payload for a mutated copy, keeping its tag. */
function mutate(envelope: string, change: (payload: Uint8Array) => Uint8Array): string {
  const at = envelope.indexOf(":");
  return `${envelope.slice(0, at)}:${b64(change(unb64(envelope.slice(at + 1))))}`;
}

// ---------------------------------------------------------------------------
// API keys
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

function apiKeyDisplay(bytes: Uint8Array, environment: "live" | "test"): string {
  return `sk0_${environment}_${base62(bytes, 43)}_${base62(crc32(bytes), 6)}`;
}

async function apiKeyVector(
  id: string,
  bytes: Uint8Array,
  environment: "live" | "test",
  tenantId: string,
) {
  return {
    id,
    display: apiKeyDisplay(bytes, environment),
    environment,
    bytes: toHex(bytes),
    tenantId,
    keyId: toHex(await webCryptoHkdf(bytes, utf8(tenantId), utf8("socket0/v1/key-id"), 16)),
    wrapKey: toHex(await webCryptoHkdf(bytes, utf8(tenantId), utf8("socket0/v1/tmk-wrap"), 32)),
  };
}

// ---------------------------------------------------------------------------
// Bucket entries
// ---------------------------------------------------------------------------

async function bucketEntry(
  id: string,
  privateKey: Uint8Array,
  apiKey: Uint8Array,
  tenantId: string,
  groupId: string,
  nonce: Uint8Array,
) {
  const keyId = toHex(await webCryptoHkdf(apiKey, utf8(tenantId), utf8("socket0/v1/key-id"), 16));
  const wrapKey = await webCryptoHkdf(apiKey, utf8(tenantId), utf8("socket0/v1/tmk-wrap"), 32);
  const sealed = await webCryptoAesGcm("encrypt", wrapKey, nonce, aad(groupId, keyId), privateKey);
  return {
    id,
    groupId,
    tenantId,
    apiKey: toHex(apiKey),
    privateKey: toHex(privateKey),
    keyId,
    wrapped: toHex(concat(nonce, sealed)),
  };
}

// ---------------------------------------------------------------------------
// The whole file
// ---------------------------------------------------------------------------

export async function buildPublishedVectors() {
  const fieldUuid = "018f2a3b00007000800000000000002a";
  const groupId = "c0ffee00-0000-4000-8000-000000000001";
  const k1 = await x25519Envelope({
    id: "x25519-field",
    recipientPrivateKey: counting(0x01),
    ephemeralPrivateKey: counting(0x81),
    nonce: counting(0xc0, 12),
    plaintext: utf8("socket0 vault-sdk known answer"),
    aad: { kind: "field", connectionUuid: fieldUuid, fieldName: "password" },
  });
  const envelopes = [
    k1,
    await x25519Envelope({
      id: "x25519-field-empty-plaintext-utf8-name",
      recipientPrivateKey: counting(0x01),
      ephemeralPrivateKey: counting(0x91),
      nonce: counting(0xd0, 12),
      plaintext: new Uint8Array(0),
      aad: { kind: "field", connectionUuid: fieldUuid, fieldName: "mot de passe é" },
    }),
    await x25519Envelope({
      id: "x25519-recovery",
      recipientPrivateKey: counting(0x41),
      ephemeralPrivateKey: counting(0xa1),
      nonce: counting(0xe0, 12),
      plaintext: counting(0x01),
      aad: { kind: "recovery", groupId, k1PublicKey: k1.recipientPublicKey },
    }),
    await xwingEnvelope(),
  ];
  const xwing = envelopes[3] ?? expectDefined();

  const fieldAad = k1.aad;
  const lowOrder = await x25519LowOrderEnvelope(k1.recipientPublicKey);
  const invalidEnvelopes = [
    ...[
      ["x25519-tag-bit-flipped", (p: Uint8Array) => flip(p, p.length - 1)],
      ["x25519-nonce-bit-flipped", (p: Uint8Array) => flip(p, 32)],
      ["x25519-ephemeral-bit-flipped", (p: Uint8Array) => flip(p, 0)],
      ["x25519-ciphertext-bit-flipped", (p: Uint8Array) => flip(p, 44, 0x80)],
    ].map(([id, change]) => ({
      id: id as string,
      envelope: mutate(k1.envelope, change as (p: Uint8Array) => Uint8Array),
      recipientPrivateKey: k1.recipientPrivateKey,
      aad: fieldAad,
      error: "VaultDecryptionError",
    })),
    {
      id: "x25519-wrong-field-name",
      envelope: k1.envelope,
      recipientPrivateKey: k1.recipientPrivateKey,
      aad: {
        kind: "field",
        connectionUuid: fieldUuid,
        fieldName: "Password",
        hex: toHex(aad(hex(fieldUuid), "Password")),
      },
      error: "VaultDecryptionError",
    },
    {
      id: "x25519-wrong-recipient",
      envelope: k1.envelope,
      recipientPrivateKey: toHex(counting(0x02)),
      aad: fieldAad,
      error: "VaultDecryptionError",
    },
    {
      id: "x25519-low-order-ephemeral",
      envelope: lowOrder,
      recipientPrivateKey: k1.recipientPrivateKey,
      aad: fieldAad,
      error: "VaultDecryptionError",
      note: "ephemeral half is u = 0; the all-zero shared secret must be refused (RFC 7748 section 6.1)",
    },
    {
      id: "x25519-payload-below-overhead",
      envelope: mutate(k1.envelope, (p) => p.subarray(0, 59)),
      recipientPrivateKey: k1.recipientPrivateKey,
      aad: fieldAad,
      error: "EnvelopeFormatError",
    },
    {
      id: "unknown-algorithm-tag",
      envelope: `x25519-hkdf-aesgcm-v9:${k1.envelope.slice(k1.envelope.indexOf(":") + 1)}`,
      recipientPrivateKey: k1.recipientPrivateKey,
      aad: fieldAad,
      error: "EnvelopeFormatError",
    },
    {
      id: "no-algorithm-tag",
      envelope: k1.envelope.slice(k1.envelope.indexOf(":") + 1),
      recipientPrivateKey: k1.recipientPrivateKey,
      aad: fieldAad,
      error: "EnvelopeFormatError",
    },
    {
      id: "payload-not-base64",
      envelope: `x25519-hkdf-aesgcm:${"*".repeat(80)}`,
      recipientPrivateKey: k1.recipientPrivateKey,
      aad: fieldAad,
      error: "EnvelopeFormatError",
    },
    {
      id: "xwing-tag-bit-flipped",
      envelope: mutate(xwing.envelope, (p) => flip(p, p.length - 1)),
      recipientPrivateKey: xwing.recipientPrivateKey,
      aad: xwing.aad,
      error: "VaultDecryptionError",
    },
    {
      id: "xwing-kem-ciphertext-bit-flipped",
      envelope: mutate(xwing.envelope, (p) => flip(p, 100)),
      recipientPrivateKey: xwing.recipientPrivateKey,
      aad: xwing.aad,
      error: "VaultDecryptionError",
      note: "ML-KEM rejects implicitly, so this surfaces as an AES-GCM tag failure",
    },
    {
      id: "xwing-payload-relabelled-x25519",
      envelope: `x25519-hkdf-aesgcm:${xwing.envelope.slice(xwing.envelope.indexOf(":") + 1)}`,
      recipientPrivateKey: k1.recipientPrivateKey,
      aad: xwing.aad,
      error: "VaultDecryptionError",
      note: "the tag decides the algorithm; read as X25519 it is an ordinary authentication failure",
    },
  ];

  const tenantId = "tnt_vectors";
  const apiKeys = [
    await apiKeyVector("live-counting", counting(0x20), "live", tenantId),
    await apiKeyVector("test-all-zero", new Uint8Array(32), "test", tenantId),
    await apiKeyVector("live-all-ff", new Uint8Array(32).fill(0xff), "live", "Tenant-Ünïcode"),
  ];
  const good = apiKeys[0]?.display ?? expectDefined();
  const swapLastChar = good.slice(0, -1) + (good.endsWith("0") ? "1" : "0");
  const invalidApiKeyRows: readonly (readonly [string, string, string])[] = [
    ["empty", "", "empty"],
    ["too-long", `${good}0`, "bad-length"],
    ["missing-segment", good.replace("_live_", "_live"), "bad-segment-count"],
    ["wrong-issuer", `sk1${good.slice(3)}`, "bad-issuer-prefix"],
    ["unknown-environment", good.replace("_live_", "_prod_"), "unknown-environment"],
    [
      "short-body",
      good.replace(/_([0-9A-Za-z]{43})_/, (_m, b: string) => `_${b.slice(1)}_`),
      "bad-body-length",
    ],
    ["short-checksum", good.slice(0, -1), "bad-checksum-length"],
    ["non-base62", `${good.slice(0, 10)}+${good.slice(11)}`, "non-base62-character"],
    [
      "body-above-2^256",
      `sk0_live_${"z".repeat(43)}_${base62(crc32(new Uint8Array(32)), 6)}`,
      "body-out-of-range",
    ],
    ["checksum-mismatch", swapLastChar, "checksum-mismatch"],
  ];
  const invalidApiKeys = invalidApiKeyRows.map(([id, display, reason]) => ({
    id,
    display,
    reason,
  }));

  const bucketGroupId = "11111111-2222-4333-8444-555555555555";
  const bucketEntries = [
    await bucketEntry(
      "x25519-k1",
      counting(0x01),
      counting(0x20),
      tenantId,
      bucketGroupId,
      counting(0x60, 12),
    ),
    await bucketEntry(
      "xwing-seed",
      GOLDEN.seed,
      counting(0x20),
      tenantId,
      groupId,
      counting(0x70, 12),
    ),
  ];
  const entry = bucketEntries[0] ?? expectDefined();
  const invalidBucketEntries = [
    { ...entry, id: "wrong-tenant", tenantId: "tnt_vectorS", error: "VaultDecryptionError" },
    { ...entry, id: "wrong-group", groupId, error: "VaultDecryptionError" },
    {
      ...entry,
      id: "truncated",
      wrapped: entry.wrapped.slice(0, -2),
      error: "VaultDecryptionError",
    },
    {
      ...entry,
      id: "tag-bit-flipped",
      wrapped: toHex(flip(hex(entry.wrapped), 59)),
      error: "VaultDecryptionError",
    },
  ];

  const v2 = await versionTwoBundle(xwing.envelope, bucketEntries[1] ?? expectDefined(), groupId);
  const v1 = unb64(GOLDEN_V1_BUNDLE_BASE64);
  const v3 = await versionThreeBundle(v1);
  const v1Groups = GOLDEN_V1_GROUPS.map((g) => ({
    groupId: g.groupId,
    privateKey: g.privateKey,
    apiKeys: [...g.apiKeys],
  }));
  const v1Fields = GOLDEN_V1_CONNECTIONS.flatMap((c, index) =>
    Object.entries(GOLDEN_V1_PLAINTEXTS[index] ?? {}).map(([name, value]) => ({
      connectionId: c.connectionId,
      groupId: c.groupId,
      field: name,
      plaintext: toHex(utf8(value)),
    })),
  );
  const bundles = [
    {
      id: "v1-golden-0.6.0",
      version: 1,
      base64: GOLDEN_V1_BUNDLE_BASE64,
      sha256: GOLDEN_V1_BUNDLE_SHA256,
      tenantId: GOLDEN_V1_TENANT_ID,
      groups: v1Groups,
      fields: v1Fields,
    },
    {
      id: "v2-xwing",
      version: 2,
      base64: b64(v2),
      sha256: await sha256Hex(v2),
      tenantId,
      groups: [{ groupId, privateKey: toHex(GOLDEN.seed), apiKeys: [toHex(counting(0x20))] }],
      fields: [
        {
          connectionId: V2_CONNECTION_ID,
          groupId,
          field: GOLDEN.fieldName,
          plaintext: toHex(GOLDEN.plaintext),
        },
      ],
    },
    {
      id: "v3-golden-relabelled",
      version: 3,
      base64: b64(v3),
      sha256: await sha256Hex(v3),
      tenantId: GOLDEN_V1_TENANT_ID,
      groups: v1Groups,
      fields: v1Fields,
    },
  ];
  const withVersion = (bytes: Uint8Array, version: number) => {
    const copy = concat(bytes);
    new DataView(copy.buffer).setUint16(8, version, true);
    return copy;
  };
  const invalidBundles = [
    { id: "v1-version-4", base64: b64(withVersion(v1, 4)), error: "UnsupportedBundleVersionError" },
    { id: "v1-version-0", base64: b64(withVersion(v1, 0)), error: "UnsupportedBundleVersionError" },
    { id: "v1-bad-magic", base64: b64(flip(v1, 0)), error: "BundleFormatError" },
    { id: "v1-truncated-header", base64: b64(v1.subarray(0, 63)), error: "BundleFormatError" },
    { id: "v1-body-bit-flipped", base64: b64(flip(v1, v1.length - 1)), checksum: false },
    { id: "v1-checksum-bit-flipped", base64: b64(flip(v1, 36)), checksum: false },
    { id: "v2-body-bit-flipped", base64: b64(flip(v2, v2.length - 1)), checksum: false },
    { id: "v3-body-bit-flipped", base64: b64(flip(v3, v3.length - 1)), checksum: false },
    // Bytes 12 and 24: the generation and built_at that versions 1 and 2 leave uncovered.
    { id: "v3-generation-bit-flipped", base64: b64(flip(v3, 12)), checksum: false },
    { id: "v3-built-at-bit-flipped", base64: b64(flip(v3, 24)), checksum: false },
    { id: "v3-checksum-bit-flipped", base64: b64(flip(v3, 36)), checksum: false },
    // Same layout, so it loads; the version 1 construction cannot match a version 3 checksum.
    { id: "v3-relabelled-version-1", base64: b64(withVersion(v3, 1)), checksum: false },
    // A version 1 bundle relabelled 3: same layout, but its checksum is version 1's.
    { id: "v1-relabelled-version-3", base64: b64(withVersion(v1, 3)), checksum: false },
  ];

  return {
    $comment:
      "Known-answer vectors for @socket0/vault-sdk. Byte strings are lowercase hex unless the key says base64; envelopes are in their '<alg>:<base64>' display form. Invalid entries name the error a conforming implementation raises; bundle entries with 'checksum: false' load but fail checksum verification. Generated by src/published-vectors.fixture.ts and checked against the SDK by src/published-vectors.test.ts.",
    format: "socket0/vault-sdk-vectors",
    version: 2,
    covers: {
      envelopes: [
        "x25519-hkdf-aesgcm (HKDF info socket0/v1)",
        "xwing-hkdf-aesgcm (HKDF info socket0/v2, X-Wing draft-connolly-cfrg-xwing-kem-11)",
      ],
      apiKey: "sk0_<live|test>_<43 base62>_<6 base62 CRC-32>, key_id and wrap_key derivations",
      bucketEntry: "nonce(12) || AES-256-GCM(wrap_key, K1 private half, AAD(group_id, key_id))",
      bundle: [1, 2, 3],
      bundleChecksum: {
        "1, 2": "SHA-256(bytes[64..])[0..28]",
        "3": "SHA-256(bytes[0..36] || SHA-256(bytes[64..]))[0..28]",
      },
    },
    envelopes: { valid: envelopes, invalid: invalidEnvelopes },
    apiKeys: { valid: apiKeys, invalid: invalidApiKeys },
    bucketEntries: { valid: bucketEntries, invalid: invalidBucketEntries },
    bundles: { valid: bundles, invalid: invalidBundles },
  };
}

export type PublishedVectors = Awaited<ReturnType<typeof buildPublishedVectors>>;

function expectDefined(): never {
  throw new Error("vector generator: missing element");
}

/** An X25519 envelope whose ephemeral half is u = 0, keyed as if the zero secret were accepted. */
async function x25519LowOrderEnvelope(recipientPublicHex: string): Promise<string> {
  const ephemeral = new Uint8Array(32);
  const contentKey = await webCryptoHkdf(
    new Uint8Array(32),
    concat(ephemeral, hex(recipientPublicHex)),
    utf8("socket0/v1"),
    32,
  );
  const nonce = counting(0xc0, 12);
  const associated = aad(hex("018f2a3b00007000800000000000002a"), "password");
  const sealed = await webCryptoAesGcm("encrypt", contentKey, nonce, associated, utf8("low order"));
  return `x25519-hkdf-aesgcm:${b64(concat(ephemeral, nonce, sealed))}`;
}

const V2_CONNECTION_ID = "018f2a3b-0000-7000-8000-000000000001";

/** A version 2 bundle: one X-Wing group, one connection, the X-Wing vector as its field. */
async function versionTwoBundle(
  envelope: string,
  entry: { readonly keyId: string; readonly wrapped: string },
  groupId: string,
): Promise<Uint8Array<ArrayBuffer>> {
  if (toHex(uuidBytes(V2_CONNECTION_ID)) !== toHex(GOLDEN.connectionUuid)) {
    throw new Error("the v2 connection must be the X-Wing vector's connection");
  }
  const bytes = await writeBundleWithChecksum({
    header: { version: 2, generation: 2n, builtAt: 1766000000000n },
    groups: [
      {
        groupId,
        publicKey: asPublicKey(goldenPublicKey()),
        generation: 0,
        bucket: [{ keyId: entry.keyId, wrapped: hex(entry.wrapped) }],
      },
    ],
    connections: [
      {
        connectionId: V2_CONNECTION_ID,
        groupId,
        target: "https://api.example.test/v2",
        visible: { provider: "example" },
        sealed: { [GOLDEN.fieldName]: envelope as SealedEnvelope },
      },
    ],
    filters: [],
  });
  return new Uint8Array(bytes);
}

/**
 * The version 3 bundle: the frozen version 1 golden bundle with its version
 * set to 3 and its checksum recomputed here from the README's construction.
 * Version 3 lays out its body exactly as version 1, so no SDK code is involved.
 */
async function versionThreeBundle(v1: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = concat(v1);
  new DataView(bytes.buffer).setUint16(8, 3, true);
  const sha256 = async (data: Uint8Array<ArrayBuffer>) =>
    new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  const body = await sha256(bytes.slice(64));
  const checksum = (await sha256(concat(bytes.subarray(0, 36), body))).subarray(0, 28);
  bytes.set(checksum, 36);
  return bytes;
}
