/**
 * The bundle checksum, computed one way for the writer and the reader alike.
 *
 * `layout.ts` documents the construction per version; this is the only code
 * that computes it. Both callers hand it a bundle backed by a plain
 * `ArrayBuffer`, because Web Crypto refuses a `SharedArrayBuffer` and each of
 * them has its own answer to one (the writer snapshots it, the reader refuses).
 */

import { UnsupportedBundleVersionError } from "../types.js";
import {
  BUNDLE_VERSION_LATEST,
  BUNDLE_VERSIONS,
  CHECKSUM_ALGORITHM,
  CHECKSUM_BYTES,
  checksumCoversHeader,
  HEADER_BYTES,
  HEADER_OFFSET,
} from "./layout.js";

/**
 * The 28-byte checksum of a whole bundle under `version`'s construction.
 *
 * The body is digested in place. For version 3 the 36 covered header bytes and
 * the body's 32-byte digest are joined into one 68-byte buffer and digested
 * again: the only copy made, and a fixed-size one.
 *
 * @throws {UnsupportedBundleVersionError} for a version this build does not
 *   implement: there is no construction to guess for it.
 */
export async function bundleChecksum(
  bundle: Uint8Array<ArrayBuffer>,
  version: number,
): Promise<Uint8Array> {
  if (!BUNDLE_VERSIONS.includes(version)) {
    throw new UnsupportedBundleVersionError(version, BUNDLE_VERSION_LATEST, BUNDLE_VERSIONS);
  }
  const body = await sha256(bundle.subarray(HEADER_BYTES));
  if (!checksumCoversHeader(version)) return body.slice(0, CHECKSUM_BYTES);
  const joined = new Uint8Array(HEADER_OFFSET.CHECKSUM + body.byteLength);
  joined.set(bundle.subarray(0, HEADER_OFFSET.CHECKSUM));
  joined.set(body, HEADER_OFFSET.CHECKSUM);
  return (await sha256(joined)).slice(0, CHECKSUM_BYTES);
}

async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  return new Uint8Array(await globalThis.crypto.subtle.digest(CHECKSUM_ALGORITHM, bytes));
}
