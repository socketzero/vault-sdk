/**
 * The vendored third-party vectors in `vectors/`, for tests only.
 *
 * Every file is read through `vendoredBytes`, which refuses it unless its
 * SHA-256 is the one `vectors/SOURCES.json` records next to the upstream
 * commit. A vector file edited in place, or re-downloaded from a moved branch,
 * fails here instead of quietly changing what the suites prove.
 *
 * Also the Web Crypto calls the SDK makes, spelled out once, so the harness
 * runs each vector through exactly the algorithm parameters `envelope.ts`,
 * `api-key.ts` and `group.ts` use.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

export const VECTORS_DIR = join(import.meta.dirname, "..", "vectors");

interface SourceFile {
  readonly path: string;
  readonly url: string;
  readonly sha256: string;
}

interface Source {
  readonly name: string;
  readonly repository: string;
  readonly commit: string;
  readonly files: readonly SourceFile[];
}

export interface Sources {
  readonly sources: readonly Source[];
}

export function sources(): Sources {
  return JSON.parse(readFileSync(join(VECTORS_DIR, "SOURCES.json"), "utf8")) as Sources;
}

export function hex(text: string): Uint8Array<ArrayBuffer> {
  if (text.length % 2 !== 0) throw new Error(`odd-length hex (${text.length})`);
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toHex(bytes: Uint8Array | ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return toHex(await crypto.subtle.digest("SHA-256", bytes));
}

/** A vendored file's bytes, after checking them against SOURCES.json. */
export async function vendoredBytes(path: string): Promise<Uint8Array<ArrayBuffer>> {
  const entry = sources()
    .sources.flatMap((source) => source.files)
    .find((file) => file.path === path);
  if (entry === undefined) throw new Error(`${path} is not listed in vectors/SOURCES.json`);
  const bytes = new Uint8Array(readFileSync(join(VECTORS_DIR, path)));
  const digest = await sha256Hex(bytes);
  if (digest !== entry.sha256) {
    throw new Error(`${path} has sha256 ${digest}, SOURCES.json pins ${entry.sha256}`);
  }
  return bytes;
}

export async function vendoredJson<T>(path: string): Promise<T> {
  return JSON.parse(new TextDecoder().decode(await vendoredBytes(path))) as T;
}

/** A vendored text file, gunzipped with the Web Streams API when it ends in `.gz`. */
export async function vendoredText(path: string): Promise<string> {
  const bytes = await vendoredBytes(path);
  if (!path.endsWith(".gz")) return new TextDecoder().decode(bytes);
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Response(stream).text();
}

// ---------------------------------------------------------------------------
// Wycheproof file shapes (only the fields the harness reads)
// ---------------------------------------------------------------------------

export type WycheproofResult = "valid" | "acceptable" | "invalid";

export interface WycheproofFile<G> {
  readonly algorithm: string;
  readonly numberOfTests: number;
  readonly testGroups: readonly G[];
}

interface WycheproofTest {
  readonly tcId: number;
  readonly comment?: string;
  readonly flags?: readonly string[];
  readonly result: WycheproofResult;
}

export interface XdhTest extends WycheproofTest {
  readonly public: string;
  readonly private: string;
  readonly shared: string;
}

export interface HkdfTest extends WycheproofTest {
  readonly ikm: string;
  readonly salt: string;
  readonly info: string;
  readonly size: number;
  readonly okm: string;
}

export interface AeadTest extends WycheproofTest {
  readonly key: string;
  readonly iv: string;
  readonly aad: string;
  readonly msg: string;
  readonly ct: string;
  readonly tag: string;
}

export interface MlKemTest extends WycheproofTest {
  readonly seed: string;
  readonly ek?: string;
  readonly c: string;
  readonly K: string;
}

export interface XdhGroup {
  readonly curve: string;
  readonly tests: readonly XdhTest[];
}

export interface HkdfGroup {
  readonly tests: readonly HkdfTest[];
}

export interface AeadGroup {
  readonly keySize: number;
  readonly ivSize: number;
  readonly tagSize: number;
  readonly tests: readonly AeadTest[];
}

export interface MlKemGroup {
  readonly parameterSet: string;
  readonly tests: readonly MlKemTest[];
}

// ---------------------------------------------------------------------------
// The Web Crypto calls the SDK makes, with the SDK's parameters
// ---------------------------------------------------------------------------

/** `envelope.ts` imports a raw 32-byte X25519 scalar behind this PKCS#8 header. */
export const PKCS8_X25519_PREFIX = hex("302e020100300506032b656e04220420");

function concat(...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** `X25519(private, public)` exactly as `envelope.ts` computes it. */
export async function webCryptoX25519(
  privateKey: Uint8Array,
  publicKey: Uint8Array,
): Promise<Uint8Array> {
  const subtle = crypto.subtle;
  const priv = await subtle.importKey(
    "pkcs8",
    concat(PKCS8_X25519_PREFIX, privateKey),
    { name: "X25519" },
    false,
    ["deriveBits"],
  );
  const pub = await subtle.importKey("raw", concat(publicKey), { name: "X25519" }, false, []);
  return new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub }, priv, 256));
}

/** HKDF-SHA256 through Web Crypto, as `envelope.ts` and `api-key.ts` call it. */
export async function webCryptoHkdf(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  bytes: number,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", concat(ikm), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: concat(salt), info: concat(info) },
      key,
      bytes * 8,
    ),
  );
}

/** AES-GCM with a 128-bit tag, as `envelope.ts` and `group.ts` call it. */
export async function webCryptoAesGcm(
  mode: "encrypt" | "decrypt",
  key: Uint8Array,
  iv: Uint8Array,
  aad: Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array> {
  const handle = await crypto.subtle.importKey("raw", concat(key), { name: "AES-GCM" }, false, [
    mode,
  ]);
  const params = { name: "AES-GCM", iv: concat(iv), additionalData: concat(aad), tagLength: 128 };
  return new Uint8Array(
    mode === "encrypt"
      ? await crypto.subtle.encrypt(params, handle, concat(data))
      : await crypto.subtle.decrypt(params, handle, concat(data)),
  );
}

export const ML_KEM_768 = "ML-KEM-768";

/** Whether this runtime's Web Crypto speaks plain ML-KEM-768 (Node 24+, not 22). */
export async function nativeMlKemAvailable(): Promise<boolean> {
  if (typeof crypto.subtle.decapsulateBits !== "function") return false;
  try {
    await crypto.subtle.importKey("raw-seed", new Uint8Array(64), ML_KEM_768, false, [
      "decapsulateBits",
    ]);
    return true;
  } catch {
    return false;
  }
}

/** ML-KEM-768 decapsulation from a 64-byte seed, through Web Crypto. */
export async function webCryptoMlKemDecapsulate(
  seed: Uint8Array,
  ciphertext: Uint8Array,
): Promise<{ publicKey: Uint8Array; sharedSecret: Uint8Array }> {
  const subtle = crypto.subtle;
  const key = await subtle.importKey("raw-seed", concat(seed), ML_KEM_768, true, [
    "decapsulateBits",
  ]);
  const pub = await subtle.getPublicKey(key, ["encapsulateBits"]);
  const publicKey = new Uint8Array(await subtle.exportKey("raw-public", pub));
  const sharedSecret = new Uint8Array(
    await subtle.decapsulateBits(ML_KEM_768, key, concat(ciphertext)),
  );
  return { publicKey, sharedSecret };
}

/** Import an ML-KEM-768 encapsulation key, as an encapsulating party would. */
export async function webCryptoMlKemImportPublic(publicKey: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw-public", concat(publicKey), ML_KEM_768, false, [
    "encapsulateBits",
  ]);
}
