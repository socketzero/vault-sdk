/**
 * The bundle reader. Used by the shard on the hot path, and by tooling offline.
 *
 * **The bundle is never deserialised.** There is no parse step, no object graph
 * and no instantiation. `readBundle` returns accessors that compute offsets and
 * read through one `DataView` over the caller's buffer, for the life of the
 * isolate. A 10 MiB bundle materialised as objects would end the isolate.
 *
 * A reader must not deserialise, must not copy, must not eagerly open, and must
 * not trust an unknown `version`.
 *
 * ## The variable-length encodings this reader agrees with the writer on
 *
 * `layout.ts` fixes every fixed-width record. It does not fix the three packed
 * blobs those records point at, so they are written down here, once:
 *
 * - **visible map** — `VISIBLE_OFFSET .. +VISIBLE_LENGTH`, a run of entries with
 *   no count, each `type u8 | key_len u16 | key utf8 | value`, where the value
 *   is `len u32 || utf8` for type 0, a `float64` for type 1, and a `u8` for
 *   type 2 (any non-zero byte is true).
 *   A packed scan of a handful of entries, rather than JSON, because the shard
 *   routes and refuses on this before touching any secret — a `JSON.parse` per
 *   request is exactly the per-record allocation the format exists to avoid.
 *   Entry order is the writer's and carries no meaning; duplicate keys are not
 *   rejected and **first match wins**, so a lookup stops at the first match.
 *   A key is resolved by comparing **bytes**: decoding every key of every entry
 *   would allocate a string per entry on the routing path — the path a refused
 *   call takes too — which is the deserialisation this format exists to avoid.
 * - **field names** — `FIELD_NAMES_OFFSET`, `FIELD_COUNT` entries of
 *   `name_len u16 | name utf8`, positionally matching the record's descriptors.
 * - **filter indices** — `FILTERS_OFFSET`, `FILTERS_COUNT` little-endian `u32`.
 *
 * Every `*_OFFSET` into `STRS` is **absolute**, not relative to the section.
 * `writeBackPlaintext` is handed a buffer and a descriptor and nothing else, so
 * a descriptor's `strs_offset` has to stand on its own; the rest follow it for
 * consistency.
 */

import { hexDecode, hexEncode, timingSafeEqual, utf8Decode, utf8Encode } from "../encoding.js";
import { bucketAssociatedData } from "../envelope.js";
import {
  asPublicKey,
  type BucketEntryView,
  BundleFormatError,
  type BundleHeader,
  type BundleView,
  type ConnectionRecord,
  type FieldDescriptor,
  FieldState,
  type FilterArgsView,
  type KeyGroupView,
  SEAL_ALGORITHM,
  type SealAlgorithm,
  type SectionEntry,
  type SectionKindName,
  UnsupportedBundleVersionError,
  type VisibleValue,
} from "../types.js";
import { bundleChecksum } from "./checksum.js";
import {
  BUCKET_ENTRY_BYTES,
  BUCKET_ENTRY_OFFSET,
  BUNDLE_MAGIC,
  BUNDLE_MAGIC_BYTES,
  BUNDLE_VERSION_LATEST,
  BUNDLE_VERSIONS,
  bucketEntryOffset,
  bucketOf,
  CHECKSUM_BYTES,
  CONN_MAX_FIELDS,
  CONN_OFFSET,
  CONN_RECORD_BYTES,
  CONNECTION_ID_BYTES,
  connRecordOffset,
  FIELD_DESCRIPTOR_BYTES,
  FIELD_DESCRIPTOR_OFFSET,
  FILT_ENTRY_BYTES,
  FILT_ENTRY_OFFSET,
  fieldDescriptorOffset,
  filtEntryOffset,
  GRUP_OFFSET,
  GRUP_RECORD_BYTES,
  GRUP_V2_KEY_RESERVED_BYTES,
  GRUP_V2_OFFSET,
  groupAlgorithmOf,
  groupKeysInline,
  groupPublicKeyBytes,
  grupRecordOffset,
  HEADER_BYTES,
  HEADER_OFFSET,
  HEADER_RESERVED_BYTES,
  INDEX_EMPTY_SLOT,
  INDEX_SLOT_BYTES,
  INDEX_SLOT_OFFSET,
  indexSlotOffset,
  KEY_ID_BYTES,
  parseUuid,
  SECTION_ENTRY_BYTES,
  SECTION_ENTRY_OFFSET,
  SECTION_KIND,
  SECTION_TABLE_OFFSET,
  sectionEntryOffset,
  sectionKindName,
  uuidHigh32,
  uuidLow32,
} from "./layout.js";

/** The three value types a `visible` entry can carry. */
const VISIBLE_TYPE = {
  String: 0,
  Number: 1,
  Boolean: 2,
} as const;

/** K1's public half, in the clear, inline in a version 1 group record. */
const PUBLIC_KEY_BYTES = 32;

/**
 * One `visible` entry, located but not decoded.
 *
 * Offsets and lengths only: a walk that handed over a decoded key and value
 * would have allocated both before the caller could say it wanted neither.
 */
interface VisibleEntry {
  readonly type: number;
  readonly keyOffset: number;
  readonly keyLength: number;
  readonly valueOffset: number;
  readonly valueLength: number;
}

/** Return `true` to stop the walk at this entry. */
type VisibleVisitor = (entry: VisibleEntry) => boolean;

/** A group id is a UUID, and `groupById` accepts only its canonical form. */
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A key id as the API writes it: 32 lowercase hex characters. */
const KEY_ID_PATTERN = /^[0-9a-f]{32}$/;

// ---------------------------------------------------------------------------
// Free functions over a raw buffer
// ---------------------------------------------------------------------------

/** A view over the whole of `bytes`, whichever slice of an ArrayBuffer it is. */
function viewOf(bytes: Uint8Array): DataView {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * Bound a read inside the blob it belongs to, not merely inside the buffer.
 *
 * A length that runs past its own section still lands on readable bytes, so a
 * `DataView` would happily return the neighbouring record's data instead of
 * failing.
 */
function need(cursor: number, bytesNeeded: number, end: number, what: string): void {
  if (cursor + bytesNeeded > end) {
    throw new BundleFormatError(`${what} runs past the end of its section`);
  }
}

/**
 * Read one field descriptor in place.
 *
 * `plain_len` is bounded by `sealed_len`, and that bound is a disclosure
 * control rather than a tidiness check. A field's slot is exactly as wide as
 * the envelope that was published into it; the plaintext is always smaller, by
 * 60 bytes (1148 for X-Wing). A `plain_len` larger than `sealed_len` therefore names bytes that
 * belong to whatever the arena placed next — in a resident buffer, very
 * plausibly another connection's opened plaintext — and `fieldBytes` would hand
 * them back as this field's secret.
 */
export function readFieldDescriptor(buffer: Uint8Array, descriptorOffset: number): FieldDescriptor {
  if (
    !Number.isInteger(descriptorOffset) ||
    descriptorOffset < 0 ||
    descriptorOffset + FIELD_DESCRIPTOR_BYTES > buffer.byteLength
  ) {
    throw new RangeError(`field descriptor offset ${descriptorOffset} is outside the buffer`);
  }
  const view = viewOf(buffer);
  const state = view.getUint8(descriptorOffset + FIELD_DESCRIPTOR_OFFSET.STATE);
  if (state !== FieldState.Sealed && state !== FieldState.Open) {
    throw new BundleFormatError(`a field descriptor's state is 0 or 1, got ${state}`);
  }
  const sealedLen = view.getUint32(descriptorOffset + FIELD_DESCRIPTOR_OFFSET.SEALED_LEN, true);
  const plainLen = view.getUint32(descriptorOffset + FIELD_DESCRIPTOR_OFFSET.PLAIN_LEN, true);
  if (plainLen > sealedLen) {
    throw new BundleFormatError(
      `a field's plaintext of ${plainLen} bytes cannot live in its ${sealedLen}-byte slot`,
    );
  }
  return {
    descriptorOffset,
    strsOffset: view.getUint32(descriptorOffset + FIELD_DESCRIPTOR_OFFSET.STRS_OFFSET, true),
    sealedLen,
    plainLen,
    state,
  };
}

/**
 * Write plaintext into the slot its own ciphertext occupied, and publish it.
 *
 * Order is load-bearing and synchronous: the plaintext bytes, then `plain_len`,
 * then `state = 1`, with no `await` between them. A reader that sees `state == 1`
 * must be guaranteed the bytes and the length are already there.
 *
 * The write always fits: an envelope is exactly 60 bytes larger than its
 * plaintext (1148 for X-Wing), unconditionally. The check below is against `sealedLen` rather than
 * `sealedLen - 60` because a group's wrapped private half occupies a slot of the
 * same shape and carries only 28 bytes of overhead.
 *
 * A duplicated open is harmless — two callers write identical bytes to identical
 * offsets and the second flag write is a no-op — which is why there is no lock
 * on this path.
 *
 * @param buffer the buffer the caller *started* from. The unwrap is async and a
 *   refresh can swap the active buffer mid-flight; writing into the newly active
 *   one would place plaintext at an offset that means something else.
 * @returns the descriptor as it now reads.
 * @throws {RangeError} if the plaintext does not fit the sealed slot.
 */
export function writeBackPlaintext(
  buffer: Uint8Array,
  descriptor: FieldDescriptor,
  plaintext: Uint8Array,
): FieldDescriptor {
  if (plaintext.byteLength > descriptor.sealedLen) {
    throw new RangeError(
      `plaintext of ${plaintext.byteLength} bytes does not fit a ${descriptor.sealedLen}-byte slot`,
    );
  }
  if (
    descriptor.strsOffset < 0 ||
    descriptor.strsOffset + plaintext.byteLength > buffer.byteLength
  ) {
    throw new RangeError(`the field's slot at ${descriptor.strsOffset} is outside the buffer`);
  }
  if (
    descriptor.descriptorOffset < 0 ||
    descriptor.descriptorOffset + FIELD_DESCRIPTOR_BYTES > buffer.byteLength
  ) {
    throw new RangeError(
      `field descriptor offset ${descriptor.descriptorOffset} is outside the buffer`,
    );
  }

  const view = viewOf(buffer);
  // One synchronous block: nothing may suspend between these three writes, and
  // the flag is published last so a concurrent reader never sees a half-open
  // field.
  buffer.set(plaintext, descriptor.strsOffset);
  view.setUint32(
    descriptor.descriptorOffset + FIELD_DESCRIPTOR_OFFSET.PLAIN_LEN,
    plaintext.byteLength,
    true,
  );
  view.setUint8(descriptor.descriptorOffset + FIELD_DESCRIPTOR_OFFSET.STATE, FieldState.Open);

  return {
    descriptorOffset: descriptor.descriptorOffset,
    strsOffset: descriptor.strsOffset,
    sealedLen: descriptor.sealedLen,
    plainLen: plaintext.byteLength,
    state: FieldState.Open,
  };
}

/**
 * Zero everything past `length`.
 *
 * Called on every load: after a swap the inactive buffer still holds the
 * previous generation's opened plaintext, and if the new bundle is shorter the
 * tail would never be overwritten at all. Residue must not outlive the
 * generation it belonged to.
 */
export function zeroTail(buffer: Uint8Array, length: number): void {
  if (!Number.isInteger(length) || length < 0 || length > buffer.byteLength) {
    throw new RangeError(`cannot zero past ${length} of a ${buffer.byteLength}-byte buffer`);
  }
  buffer.fill(0, length);
}

// ---------------------------------------------------------------------------
// The decoy unwrap
// ---------------------------------------------------------------------------

/** Fixed decoy material, so the decoy costs the same on every miss. */
const DECOY_KEY_MATERIAL = new Uint8Array(32).fill(0x5a);
/** A real salt is `utf8(tenant_id)`; a UUID is what a tenant id looks like. */
const DECOY_TENANT_ID = "5a5a5a5a-5a5a-5a5a-5a5a-5a5a5a5a5a5a";
const DECOY_GROUP_ID = "a5a5a5a5-a5a5-a5a5-a5a5-a5a5a5a5a5a5";
/** The two info strings a real bucket derivation uses, and their two lengths. */
const HKDF_INFO_KEY_ID = "socket0/v1/key-id";
const HKDF_INFO_WRAP_KEY = "socket0/v1/tmk-wrap";
const KEY_ID_DERIVED_BYTES = 16;
const WRAP_KEY_BYTES = 32;
/** `nonce(12) || ciphertext(32) || tag(16)`, the shape of a real bucket entry. */
const DECOY_ENTRY = new Uint8Array(60);
const WRAP_NONCE_BYTES = 12;

/** HKDF-SHA256 over the decoy material, the shape `api-key.ts` derives with. */
async function decoyDerive(info: string, byteLength: number): Promise<Uint8Array<ArrayBuffer>> {
  const material = await crypto.subtle.importKey("raw", DECOY_KEY_MATERIAL, "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: utf8Encode(DECOY_TENANT_ID),
      info: utf8Encode(info),
    },
    material,
    byteLength * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Perform a dummy unwrap against a fixed decoy group.
 *
 * A miss costs one read and a hit costs a read, an unwrap and a decrypt; the
 * difference is observable and says whether a connection id exists. The shard
 * promises every pre-relay refusal is indistinguishable, and that promise has
 * to cover elapsed time. Roughly 0.03 ms, on a path that is already refusing.
 *
 * **It mirrors a real unwrap operation for operation**, because approximate is
 * not good enough here. A real unwrap derives *two* values — the key id and the
 * wrap key, under different info strings and to different lengths — imports the
 * wrap key, and decrypts the entry under associated data built from the group
 * id and the derived key id. A decoy that derived once and decrypted measured
 * about 12% short, and short in the same direction every time, which is the
 * worst shape a timing signal can have: a systematic bias is separable from
 * noise by averaging, so repeating the probe recovers the answer the decoy was
 * there to hide. The two derivations run concurrently exactly as `group.ts`
 * runs them, so the decoy's latency is the real path's latency and not its
 * total work.
 */
export async function decoyUnwrap(): Promise<void> {
  const [keyId, wrapKey] = await Promise.all([
    decoyDerive(HKDF_INFO_KEY_ID, KEY_ID_DERIVED_BYTES),
    decoyDerive(HKDF_INFO_WRAP_KEY, WRAP_KEY_BYTES),
  ]);
  const key = await crypto.subtle.importKey("raw", wrapKey, { name: "AES-GCM" }, false, [
    "decrypt",
  ]);
  try {
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: DECOY_ENTRY.subarray(0, WRAP_NONCE_BYTES),
        additionalData: copyOf(bucketAssociatedData(DECOY_GROUP_ID, hexEncode(keyId))),
      },
      key,
      DECOY_ENTRY.subarray(WRAP_NONCE_BYTES),
    );
  } catch {
    // Always fails, by construction. Spending the time is the entire point.
  }
}

// ---------------------------------------------------------------------------
// readBundle
// ---------------------------------------------------------------------------

/**
 * Open a view over a bundle.
 *
 * Validates the magic, the header size and the section table only; the checksum
 * is verified separately via `view.verifyChecksum()`, once, at load.
 *
 * @param buffer the bundle. Held by reference — the view reads and writes back
 *   into these exact bytes.
 * @throws {BundleFormatError} on a bad magic, a truncated header, a missing
 *   required section, a section table that points outside the buffer, or a
 *   field that arrives already open.
 * @throws {UnsupportedBundleVersionError} on a version this reader does not
 *   know. Refuse the whole bundle and keep serving the previous generation:
 *   partial understanding of a security artifact is worse than none.
 */
export function readBundle(buffer: Uint8Array | ArrayBuffer): BundleView {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const view = viewOf(bytes);

  const header = readHeader(bytes, view);
  const sections = readSectionTable(bytes, view, header.sections);

  const indx = requiredSection(sections, "INDX");
  const conn = requiredSection(sections, "CONN");
  const grup = requiredSection(sections, "GRUP");
  const filt = requiredSection(sections, "FILT");
  // Not required — the schema does not list STRS — but a bundle carrying any
  // sealed value must have somewhere to put it, which `assertMutableSlotsIsolated`
  // enforces the moment a mutable slot exists.
  const strs = sections.get(SECTION_KIND.STRS);

  // CONN and FILT are pure arrays of fixed-width records, so their length is
  // exactly count * width and anything else is a lie about one of the two.
  assertSectionExact(conn, CONN_RECORD_BYTES, "CONN");
  assertSectionExact(filt, FILT_ENTRY_BYTES, "FILT");
  // GRUP carries its buckets after the records, so it can only be bounded.
  assertSectionHolds(grup, GRUP_RECORD_BYTES, "GRUP");

  const slots = indexSlots(indx);
  const connectionCount = conn.count;
  const groupCount = grup.count;

  assertEntirelySealed(bytes, view, conn, grup);
  const keysInArena = !groupKeysInline(header.version);
  if (keysInArena) assertGroupKeys(bytes, view, grup, strs);
  assertMutableSlotsIsolated(bytes, view, conn, grup, filt, strs, keysInArena);

  // ---- shared primitives ------------------------------------------------

  /**
   * A view into the buffer, never a copy: the caller gets the bytes in place.
   *
   * Every offset reaching here was read as a `uint32` or computed from one, so
   * the only way out of the buffer is off the end.
   */
  function slice(offset: number, length: number, what: string): Uint8Array {
    if (offset + length > bytes.byteLength) {
      throw new BundleFormatError(`${what} at ${offset}+${length} is outside the buffer`);
    }
    return bytes.subarray(offset, offset + length);
  }

  function text(offset: number, length: number, what: string): string {
    return utf8Decode(slice(offset, length, what));
  }

  // ---- visible map ------------------------------------------------------

  /**
   * Walk the packed `visible` entries, stopping when `visit` says so.
   *
   * A linear scan, deliberately: the map holds a handful of routing hints, and a
   * per-record hash table would cost more to build at publish time than a scan
   * this short could ever save.
   *
   * **Nothing is decoded here.** `visit` is handed the offsets and lengths of
   * the key and the value and decides what, if anything, is worth turning into
   * a JavaScript value. The map is read on the routing path — the path a
   * refused call takes as well — so decoding every key of every entry in order
   * to compare it would allocate a string per entry, per request, to throw all
   * but one of them away. That is the deserialisation this format exists to
   * avoid, and it is why `visible` compares bytes instead.
   */
  function walkVisible(start: number, length: number, visit: VisibleVisitor): void {
    slice(start, length, "the visible map");
    const end = start + length;
    let cursor = start;

    while (cursor < end) {
      need(cursor, 3, end, "a visible entry");
      const type = view.getUint8(cursor);
      const keyLength = view.getUint16(cursor + 1, true);
      cursor += 3;
      need(cursor, keyLength, end, "a visible key");
      const keyOffset = cursor;
      cursor += keyLength;

      let valueOffset = cursor;
      let valueLength: number;
      if (type === VISIBLE_TYPE.String) {
        need(cursor, 4, end, "a visible string's length");
        valueLength = view.getUint32(cursor, true);
        cursor += 4;
        valueOffset = cursor;
        need(cursor, valueLength, end, "a visible string");
        cursor += valueLength;
      } else if (type === VISIBLE_TYPE.Number) {
        need(cursor, 8, end, "a visible number");
        valueLength = 8;
        cursor += 8;
      } else if (type === VISIBLE_TYPE.Boolean) {
        need(cursor, 1, end, "a visible boolean");
        valueLength = 1;
        cursor += 1;
      } else {
        throw new BundleFormatError(`unknown visible value type ${type}`);
      }

      if (visit({ type, keyOffset, keyLength, valueOffset, valueLength })) {
        return;
      }
    }
  }

  /** Compare a key in place with the bytes wanted, without decoding either. */
  function keyIs(entry: VisibleEntry, wanted: Uint8Array): boolean {
    if (entry.keyLength !== wanted.byteLength) {
      return false;
    }
    for (let i = 0; i < entry.keyLength; i += 1) {
      if (view.getUint8(entry.keyOffset + i) !== wanted[i]) {
        return false;
      }
    }
    return true;
  }

  /** Decode one entry's value. Called for the one entry that was asked for. */
  function visibleValueOf(entry: VisibleEntry): VisibleValue {
    if (entry.type === VISIBLE_TYPE.String) {
      return text(entry.valueOffset, entry.valueLength, "a visible string");
    }
    if (entry.type === VISIBLE_TYPE.Number) {
      return view.getFloat64(entry.valueOffset, true);
    }
    // The walk rejects every other type, so this is the boolean case. Any
    // non-zero byte is true.
    return view.getUint8(entry.valueOffset) !== 0;
  }

  // ---- field names ------------------------------------------------------

  /** Walk `count` packed names, handing each one's bytes to `visit` by index. */
  function walkFieldNames(
    start: number,
    count: number,
    visit: (index: number, name: Uint8Array) => boolean,
  ): void {
    let cursor = start;
    for (let index = 0; index < count; index += 1) {
      need(cursor, 2, bytes.byteLength, "a field name's length");
      const nameLength = view.getUint16(cursor, true);
      cursor += 2;
      const name = slice(cursor, nameLength, "a field name");
      cursor += nameLength;
      if (visit(index, name)) {
        return;
      }
    }
  }

  // ---- connection records -----------------------------------------------

  function assertConnRecordOffset(recordOffset: number): void {
    const start = conn.offset;
    const addressable =
      recordOffset >= start &&
      recordOffset + CONN_RECORD_BYTES <= start + conn.length &&
      (recordOffset - start) % CONN_RECORD_BYTES === 0;
    if (!addressable) {
      throw new BundleFormatError(`${recordOffset} is not the offset of a connection record`);
    }
  }

  function makeConnectionRecord(recordOffset: number): ConnectionRecord {
    const idOffset = recordOffset + CONN_OFFSET.ID;
    const fieldCount = view.getUint32(recordOffset + CONN_OFFSET.FIELD_COUNT, true);
    const fieldNamesOffset = view.getUint32(recordOffset + CONN_OFFSET.FIELD_NAMES_OFFSET, true);

    return {
      recordOffset,
      groupIndex: view.getUint32(recordOffset + CONN_OFFSET.GROUP_INDEX, true),

      idBytes: () => slice(idOffset, CONNECTION_ID_BYTES, "a connection id"),

      // Four word comparisons through the same view the index used, rather than
      // sixteen byte reads or a copy: the fingerprint is a filter and not a
      // proof, so this runs on every candidate hit.
      matchesId: (id: Uint8Array): boolean => {
        if (id.byteLength !== CONNECTION_ID_BYTES) {
          return false;
        }
        const candidate = viewOf(id);
        for (let word = 0; word < CONNECTION_ID_BYTES; word += 4) {
          if (view.getUint32(idOffset + word, false) !== candidate.getUint32(word, false)) {
            return false;
          }
        }
        return true;
      },

      target: () =>
        text(
          view.getUint32(recordOffset + CONN_OFFSET.TARGET_OFFSET, true),
          view.getUint32(recordOffset + CONN_OFFSET.TARGET_LENGTH, true),
          "the target",
        ),

      // The one caller that legitimately decodes every key, because every key
      // is what it was asked for.
      visibleKeys: () => {
        const keys: string[] = [];
        walkVisible(
          view.getUint32(recordOffset + CONN_OFFSET.VISIBLE_OFFSET, true),
          view.getUint32(recordOffset + CONN_OFFSET.VISIBLE_LENGTH, true),
          (entry) => {
            keys.push(text(entry.keyOffset, entry.keyLength, "a visible key"));
            return false;
          },
        );
        return keys;
      },

      // One encode of the name asked for, then byte comparisons in place: no
      // key is decoded and no value but the matching one. First match wins and
      // the walk stops there — duplicate keys are legal and not rejected.
      visible: (name: string): VisibleValue | undefined => {
        const wanted = utf8Encode(name);
        let found: VisibleValue | undefined;
        walkVisible(
          view.getUint32(recordOffset + CONN_OFFSET.VISIBLE_OFFSET, true),
          view.getUint32(recordOffset + CONN_OFFSET.VISIBLE_LENGTH, true),
          (entry) => {
            if (!keyIs(entry, wanted)) {
              return false;
            }
            found = visibleValueOf(entry);
            return true;
          },
        );
        return found;
      },

      // Zero means "does not expire": the epoch itself is not a usable expiry.
      expiresAt: () => {
        const millis = view.getBigUint64(recordOffset + CONN_OFFSET.EXPIRES_AT, true);
        return millis === 0n ? null : Number(millis);
      },

      // The one accessor that copies. A run of uint32 in the buffer has no
      // alignment guarantee, so it cannot be aliased by a `Uint32Array`; it is a
      // handful of indices, not a credential.
      filterIndices: () => {
        const start = view.getUint32(recordOffset + CONN_OFFSET.FILTERS_OFFSET, true);
        const count = view.getUint32(recordOffset + CONN_OFFSET.FILTERS_COUNT, true);
        slice(start, count * 4, "the filter indices");
        const indices = new Uint32Array(count);
        for (let i = 0; i < count; i += 1) {
          indices[i] = view.getUint32(start + i * 4, true);
        }
        return indices;
      },

      fieldNames: () => {
        const names: string[] = [];
        walkFieldNames(fieldNamesOffset, fieldCount, (_index, name) => {
          names.push(utf8Decode(name));
          return false;
        });
        return names;
      },

      // Compares encoded bytes rather than decoding every name, so looking up
      // one field does not allocate a string per field it walks past.
      field: (name: string): FieldDescriptor | undefined => {
        const wanted = utf8Encode(name);
        let descriptor: FieldDescriptor | undefined;
        walkFieldNames(fieldNamesOffset, fieldCount, (index, candidate) => {
          if (!timingSafeEqual(wanted, candidate)) {
            return false;
          }
          descriptor = readFieldDescriptor(bytes, fieldDescriptorOffset(recordOffset, index));
          return true;
        });
        return descriptor;
      },

      // Re-reads the descriptor: another request may have opened this field
      // since the caller took its snapshot, and the live flag is what decides
      // whether these bytes are an envelope or the secret.
      fieldBytes: (descriptor: FieldDescriptor): Uint8Array => {
        const live = readFieldDescriptor(bytes, descriptor.descriptorOffset);
        const length = live.state === FieldState.Open ? live.plainLen : live.sealedLen;
        return slice(live.strsOffset, length, "a field");
      },
    };
  }

  function connectionAt(recordOffset: number): ConnectionRecord {
    assertConnRecordOffset(recordOffset);
    return makeConnectionRecord(recordOffset);
  }

  // ---- groups and filters -----------------------------------------------

  function makeBucketEntry(entryOffset: number): BucketEntryView {
    const keyId = (): Uint8Array =>
      slice(entryOffset + BUCKET_ENTRY_OFFSET.KEY_ID, KEY_ID_BYTES, "a key id");
    return {
      entryOffset,
      keyIdBytes: keyId,
      keyIdHex: () => hexEncode(keyId()),
      wrapped: () =>
        slice(
          view.getUint32(entryOffset + BUCKET_ENTRY_OFFSET.WRAPPED_OFFSET, true),
          view.getUint32(entryOffset + BUCKET_ENTRY_OFFSET.WRAPPED_LENGTH, true),
          "a wrapped private half",
        ),
    };
  }

  function group(index: number): KeyGroupView | undefined {
    if (!Number.isInteger(index) || index < 0 || index >= groupCount) {
      return undefined;
    }
    const recordOffset = grupRecordOffset(grup.offset, index);
    const bucketOffset = view.getUint32(recordOffset + GRUP_OFFSET.BUCKET_OFFSET, true);
    const bucketSize = view.getUint32(recordOffset + GRUP_OFFSET.BUCKET_COUNT, true);
    const groupIdBytes = (): Uint8Array =>
      slice(recordOffset + GRUP_OFFSET.GROUP_ID, CONNECTION_ID_BYTES, "a group id");

    return {
      groupIndex: index,
      recordOffset,
      bucketSize,
      groupIdBytes,
      groupId: () => formatUuid(groupIdBytes()),
      // Branded in place, never copied: `asPublicKey` only asserts the length,
      // and the slice is exactly the group's public half where it lies — inline
      // in versions 1 and 3, in STRS in version 2, where `assertGroupKeys` has already
      // checked the region and the length at load.
      publicKey: () =>
        asPublicKey(
          keysInArena
            ? slice(
                view.getUint32(recordOffset + GRUP_V2_OFFSET.PUBLIC_OFFSET, true),
                view.getUint32(recordOffset + GRUP_V2_OFFSET.PUBLIC_LENGTH, true),
                "a public half",
              )
            : slice(recordOffset + GRUP_OFFSET.PUBLIC_KEY, PUBLIC_KEY_BYTES, "a public half"),
        ),
      algorithm: (): SealAlgorithm =>
        keysInArena
          ? groupAlgorithmOf(view.getUint32(recordOffset + GRUP_V2_OFFSET.ALGORITHM, true))
          : SEAL_ALGORITHM,
      generation: () => view.getUint32(recordOffset + GRUP_OFFSET.GENERATION, true),
      bucketEntry: (entryIndex: number): BucketEntryView | undefined =>
        Number.isInteger(entryIndex) && entryIndex >= 0 && entryIndex < bucketSize
          ? makeBucketEntry(bucketEntryOffset(bucketOffset, entryIndex))
          : undefined,
      findBucketEntry: (keyId: string): BucketEntryView | undefined => {
        if (!KEY_ID_PATTERN.test(keyId)) {
          return undefined;
        }
        const wanted = hexDecode(keyId);
        // The scan runs to the end and never stops early on a hit. `group.ts`
        // spells out why (adr/0012): returning on first match makes the elapsed
        // time depend on where in the bucket the match sits, which is an oracle
        // for the key ids a group holds. This is the hot shard path, so it is the
        // one place that must not leak.
        let match: BucketEntryView | undefined;
        for (let i = 0; i < bucketSize; i += 1) {
          const offset = bucketEntryOffset(bucketOffset, i);
          const candidate = slice(offset + BUCKET_ENTRY_OFFSET.KEY_ID, KEY_ID_BYTES, "a key id");
          if (timingSafeEqual(wanted, candidate)) {
            match = makeBucketEntry(offset);
          }
        }
        return match;
      },
      privateKeyDescriptor: () =>
        readFieldDescriptor(bytes, recordOffset + GRUP_OFFSET.PRIVATE_DESCRIPTOR),
    };
  }

  function groupById(groupId: string): KeyGroupView | undefined {
    if (!UUID_PATTERN.test(groupId)) {
      return undefined;
    }
    const wanted = hexDecode(groupId.replaceAll("-", ""));
    for (let index = 0; index < groupCount; index += 1) {
      const candidate = group(index);
      if (candidate !== undefined && timingSafeEqual(wanted, candidate.groupIdBytes())) {
        return candidate;
      }
    }
    return undefined;
  }

  function filter(index: number): FilterArgsView | undefined {
    if (!Number.isInteger(index) || index < 0 || index >= filt.count) {
      return undefined;
    }
    const entryOffset = filtEntryOffset(filt.offset, index);
    return {
      filterIndex: index,
      kind: view.getUint32(entryOffset + FILT_ENTRY_OFFSET.KIND, true),
      args: () =>
        slice(
          view.getUint32(entryOffset + FILT_ENTRY_OFFSET.ARGS_OFFSET, true),
          view.getUint32(entryOffset + FILT_ENTRY_OFFSET.ARGS_LENGTH, true),
          "a filter's arguments",
        ),
    };
  }

  // ---- lookup -----------------------------------------------------------

  /**
   * One masked slot read, a fingerprint compare, then a full id verify.
   *
   * A fingerprint mismatch is a miss resolved without reading `CONN` at all,
   * which is what makes a miss cost one read.
   */
  function lookup(connectionId: string): ConnectionRecord | undefined {
    const uuid = tryParseUuid(connectionId);
    if (uuid === undefined) {
      return undefined;
    }

    const fingerprint = uuidHigh32(uuid);
    let slot = bucketOf(uuidLow32(uuid), slots);
    for (let probe = 0; probe < slots; probe += 1) {
      const slotOffset = indexSlotOffset(indx.offset, slot);
      const recordOffset = view.getUint32(slotOffset + INDEX_SLOT_OFFSET.CONN_OFFSET, true);
      if (recordOffset === INDEX_EMPTY_SLOT) {
        return undefined;
      }
      if (view.getUint32(slotOffset + INDEX_SLOT_OFFSET.FINGERPRINT, true) === fingerprint) {
        assertConnRecordOffset(recordOffset);
        const record = makeConnectionRecord(recordOffset);
        if (record.matchesId(uuid)) {
          return record;
        }
      }
      slot = (slot + 1) & (slots - 1);
    }
    // Reachable only in a table with no empty slot at all, which the 0.25 load
    // factor forbids; a corrupt index must still terminate.
    return undefined;
  }

  // ---- the view ---------------------------------------------------------

  let checksumVerification: Promise<boolean> | undefined;

  return {
    header,
    buffer: bytes,
    connectionCount,
    groupCount,

    section: (kind: SectionKindName) => sections.get(SECTION_KIND[kind]),

    // Verified once and memoised: a write-back mutates the covered bytes by
    // design, so a second computation would report a bundle as corrupt for
    // having done exactly what it is there to do.
    verifyChecksum: () => {
      checksumVerification ??= verifyChecksum(bytes, header.version);
      return checksumVerification;
    },

    lookup,
    connectionAt,
    group,
    groupById,
    filter,
    writeBack: (descriptor: FieldDescriptor, plaintext: Uint8Array) =>
      writeBackPlaintext(bytes, descriptor, plaintext),
  };
}

// ---------------------------------------------------------------------------
// Load-time validation
// ---------------------------------------------------------------------------

function readHeader(bytes: Uint8Array, view: DataView): BundleHeader {
  if (bytes.byteLength < HEADER_BYTES) {
    throw new BundleFormatError(
      `a bundle is at least ${HEADER_BYTES} bytes, got ${bytes.byteLength}`,
    );
  }
  for (let i = 0; i < BUNDLE_MAGIC_BYTES.byteLength; i += 1) {
    if (bytes[HEADER_OFFSET.MAGIC + i] !== BUNDLE_MAGIC_BYTES[i]) {
      throw new BundleFormatError(`not a bundle: the magic is not ${BUNDLE_MAGIC}`);
    }
  }

  // The versions this reader implements, and no other in either direction:
  // partial understanding of a security artifact is worse than none.
  const version = view.getUint16(HEADER_OFFSET.VERSION, true);
  if (!BUNDLE_VERSIONS.includes(version)) {
    throw new UnsupportedBundleVersionError(version, BUNDLE_VERSION_LATEST, BUNDLE_VERSIONS);
  }

  const flags = view.getUint16(HEADER_OFFSET.FLAGS, true);
  if (flags !== 0) {
    // Reserved bits are reserved: a writer that set one meant something by it,
    // and this reader does not know what.
    throw new BundleFormatError(`the header flags are reserved and must be zero, got ${flags}`);
  }

  // Reserved, and refused rather than ignored: a writer that put something here
  // meant something by it, and this reader does not know what.
  for (let i = 0; i < HEADER_RESERVED_BYTES; i += 1) {
    if (bytes[HEADER_OFFSET.RESERVED + i] !== 0) {
      throw new BundleFormatError("the header's reserved bytes must be zero");
    }
  }

  const sections = view.getUint32(HEADER_OFFSET.SECTIONS, true);
  if (SECTION_TABLE_OFFSET + sections * SECTION_ENTRY_BYTES > bytes.byteLength) {
    throw new BundleFormatError(`the section table of ${sections} entries is truncated`);
  }

  return {
    magic: BUNDLE_MAGIC,
    version,
    flags,
    generation: view.getBigUint64(HEADER_OFFSET.GENERATION, true),
    builtAt: view.getBigUint64(HEADER_OFFSET.BUILT_AT, true),
    sections,
  };
}

/**
 * Walk the section table into a map by kind.
 *
 * An unknown kind is kept and never looked at, which is what lets a new section
 * appear without a version bump.
 */
function readSectionTable(
  bytes: Uint8Array,
  view: DataView,
  count: number,
): Map<number, SectionEntry> {
  const tableEnd = SECTION_TABLE_OFFSET + count * SECTION_ENTRY_BYTES;
  const sections = new Map<number, SectionEntry>();

  for (let i = 0; i < count; i += 1) {
    const entryOffset = sectionEntryOffset(i);
    const entry: SectionEntry = {
      kind: view.getUint32(entryOffset + SECTION_ENTRY_OFFSET.KIND, true),
      offset: view.getUint32(entryOffset + SECTION_ENTRY_OFFSET.OFFSET, true),
      length: view.getUint32(entryOffset + SECTION_ENTRY_OFFSET.LENGTH, true),
      count: view.getUint32(entryOffset + SECTION_ENTRY_OFFSET.COUNT, true),
    };
    // An empty section may point anywhere, including nowhere: there is nothing
    // to read and a writer should not have to invent a placeholder offset.
    const outside = entry.offset < tableEnd || entry.offset + entry.length > bytes.byteLength;
    if (entry.length !== 0 && outside) {
      throw new BundleFormatError(
        `section ${sectionKindName(entry.kind)} at ${entry.offset}+${entry.length} lies outside the buffer`,
      );
    }
    if (sections.has(entry.kind)) {
      throw new BundleFormatError(`section ${sectionKindName(entry.kind)} appears twice`);
    }
    sections.set(entry.kind, entry);
  }
  return sections;
}

/**
 * Fetch a section `bundle/schema.json` lists as required, or refuse the bundle.
 *
 * The schema requires `header`, `index`, `groups`, `connections` and `filters`,
 * and a reader that quietly served a bundle missing one would be serving a
 * different artifact than the one the format describes: an absent INDX turns
 * every lookup into a miss and an absent GRUP turns every connection into one
 * whose key group cannot be found — refusals that look exactly like a correct
 * answer and would have the shard keep serving a bundle it should have
 * rejected in favour of the previous generation. Present-and-empty is a
 * different statement from absent, and remains legal.
 */
function requiredSection(sections: Map<number, SectionEntry>, kind: SectionKindName): SectionEntry {
  const entry = sections.get(SECTION_KIND[kind]);
  if (entry === undefined) {
    throw new BundleFormatError(`a bundle must carry a ${kind} section`);
  }
  return entry;
}

/**
 * A section's record count must fit the bytes the section actually holds.
 *
 * `count` and `length` are two independent uint32 out of the same table, and
 * every walk below is driven by `count`. Left unchecked, a count larger than
 * the section reads the section that follows it as records of this one's shape.
 */
/**
 * A fixed-width section's record count and its byte length must agree exactly.
 *
 * The obvious check is one-sided — "the records fit in the bytes" — and that is
 * not enough. `count` is what the seal audit and `connectionCount` iterate,
 * while `lookup` reaches a record through the index and bounds it by `length`.
 * A `count` *lower* than the bytes allow therefore satisfies a `<=` check while
 * hiding records from every audit that walks the section and leaving them fully
 * reachable through the index: an attacker who can write to the store puts a
 * pre-opened record past `count`, and it reads back as chosen plaintext.
 *
 * Requiring equality removes the gap rather than patching one of its exits. It
 * costs nothing: the writer computes both numbers from the same record list.
 */
function assertSectionExact(entry: SectionEntry, recordBytes: number, kind: string): void {
  if (entry.count * recordBytes !== entry.length) {
    throw new BundleFormatError(
      `section ${kind} claims ${entry.count} records but holds ${entry.length} bytes, ` +
        `which is not ${entry.count} * ${recordBytes}`,
    );
  }
}

/**
 * A section whose records are followed by variable-width data — GRUP, whose
 * buckets are nested after the fixed records — can only be bounded, not pinned.
 */
function assertSectionHolds(entry: SectionEntry, recordBytes: number, kind: string): void {
  if (entry.count * recordBytes > entry.length) {
    throw new BundleFormatError(
      `section ${kind} claims ${entry.count} records but holds only ${entry.length} bytes`,
    );
  }
}

/**
 * A freshly loaded bundle is **entirely sealed**, and this enforces it.
 *
 * The catalog states it as a property of a refresh: the new buffer is entirely
 * sealed and every connection unseals once more. It is also the reader's only
 * defence against the cheapest attack on the format. The checksum is unkeyed
 * and therefore forgeable by anyone who can write to the store, so an attacker
 * with that access can overwrite a field's arena slot with bytes of their
 * choosing, set `plain_len`, set `state` to `1`, and re-stamp a valid checksum.
 * The field then reads back as attacker-chosen plaintext with **no
 * cryptography executed at all** — the open path is skipped entirely, because
 * the whole point of `state == 1` is that there is nothing left to do.
 *
 * Sealing is the property that makes a forged bundle able to misroute a call
 * but not to produce a credential, and it only holds if `state == 0` and
 * `plain_len == 0` are checked before the cache is trusted.
 */
function assertEntirelySealed(
  bytes: Uint8Array,
  view: DataView,
  conn: SectionEntry,
  grup: SectionEntry,
): void {
  // Every record the *bytes* can hold, not every record the count admits to.
  // `lookup` reaches a record through the index and bounds it by the section's
  // length, so auditing by `count` would leave anything past it unaudited and
  // still reachable. `assertSectionExact` already makes these equal for a
  // well-formed bundle; deriving the bound from the length as well means this
  // audit does not depend on that check having run.
  const addressable = Math.floor(conn.length / CONN_RECORD_BYTES);
  for (let index = 0; index < addressable; index += 1) {
    const recordOffset = connRecordOffset(conn.offset, index);
    const fieldCount = view.getUint32(recordOffset + CONN_OFFSET.FIELD_COUNT, true);
    if (fieldCount > CONN_MAX_FIELDS) {
      throw new BundleFormatError(
        `a connection record holds at most ${CONN_MAX_FIELDS} fields, got ${fieldCount}`,
      );
    }
    for (let field = 0; field < fieldCount; field += 1) {
      assertSealed(
        readFieldDescriptor(bytes, fieldDescriptorOffset(recordOffset, field)),
        `field ${field} of the connection at ${recordOffset}`,
      );
    }
  }

  for (let index = 0; index < grup.count; index += 1) {
    assertSealed(
      readFieldDescriptor(
        bytes,
        grupRecordOffset(grup.offset, index) + GRUP_OFFSET.PRIVATE_DESCRIPTOR,
      ),
      `the private half of group ${index}`,
    );
  }
}

function assertSealed(descriptor: FieldDescriptor, what: string): void {
  if (descriptor.state !== FieldState.Sealed || descriptor.plainLen !== 0) {
    throw new BundleFormatError(`${what} arrives open; a freshly loaded bundle is entirely sealed`);
  }
}

/**
 * A version 2 group's key fields, all checked at load.
 *
 * The algorithm code must be known, its reserved bytes zero, the length the
 * one its algorithm has, and the region inside STRS. A code forged down to
 * X25519 leaves a 1216-byte length behind, so it is refused here rather than
 * handing a relay `algorithm() === X25519` for an X-Wing group. Whether the
 * region aliases a writable slot is `assertMutableSlotsIsolated`'s to decide.
 */
function assertGroupKeys(
  bytes: Uint8Array,
  view: DataView,
  grup: SectionEntry,
  strs: SectionEntry | undefined,
): void {
  for (let g = 0; g < grup.count; g += 1) {
    const at = grupRecordOffset(grup.offset, g);
    for (let i = 0; i < GRUP_V2_KEY_RESERVED_BYTES; i += 1) {
      if (bytes[at + GRUP_V2_OFFSET.KEY_RESERVED + i] !== 0) {
        throw new BundleFormatError(`the reserved key bytes of group ${g} must be zero`);
      }
    }
    const algorithm = groupAlgorithmOf(view.getUint32(at + GRUP_V2_OFFSET.ALGORITHM, true));
    const length = view.getUint32(at + GRUP_V2_OFFSET.PUBLIC_LENGTH, true);
    const expected = groupPublicKeyBytes(algorithm);
    if (length !== expected) {
      throw new BundleFormatError(
        `the public half of group ${g} is ${length} bytes, but ${algorithm === SEAL_ALGORITHM ? "X25519" : "X-Wing"} public halves are ${expected}`,
      );
    }
    const start = view.getUint32(at + GRUP_V2_OFFSET.PUBLIC_OFFSET, true);
    if (strs === undefined || start < strs.offset || start + length > strs.offset + strs.length) {
      throw new BundleFormatError(`the public half of group ${g} lies outside the STRS arena`);
    }
  }
}

/** A half-open byte interval `[start, end)` together with what named it. */
type Region = readonly [start: number, end: number, what: string];

/**
 * Every mutable slot must alias nothing.
 *
 * A **mutable slot** is a region `writeBack` overwrites in place: a field's arena
 * slot, and a group's private-key scratch. Until this audit the reader bounded
 * every pointer against the buffer but never compared pointers against one
 * another, and that gap is the cheapest attack on the format.
 *
 * The checksum is unkeyed, so store-write access is enough to forge a bundle.
 * `assertEntirelySealed` stops the obvious forgery — a field that arrives already
 * open — but not this one: point a connection's `target` (or a `visible` value, a
 * field name, a filter's args, or a second field's descriptor) at a *still-sealed*
 * field's slot, and the bundle loads clean because that field is `state == 0`.
 * Then the shard's own legitimate open writes the plaintext into the slot, and the
 * aliased reader — `target()` is routing data that gets resolved and logged — hands
 * the decrypted credential back with no cryptography run by the attacker.
 *
 * The defence is structural. Collect every mutable slot and every immutable region
 * a record points at, then require that no mutable slot lies outside STRS, overlaps
 * another mutable slot, or overlaps any immutable region. The writer already lays
 * the arena out this way — mutable values are placed uniquely, immutable ones are
 * interned and freely shared — so this rejects only forged bundles. Interned
 * duplicates share offsets among themselves, never with a mutable slot, so a
 * legitimate bundle full of them still passes.
 *
 * Runs once per load, never per request; the sort and the sweep are off the hot
 * path entirely.
 */
function assertMutableSlotsIsolated(
  bytes: Uint8Array,
  view: DataView,
  conn: SectionEntry,
  grup: SectionEntry,
  filt: SectionEntry,
  strs: SectionEntry | undefined,
  keysInArena: boolean,
): void {
  const mutable: Region[] = [];
  const immutable: Region[] = [];
  const addImmutable = (start: number, length: number, what: string): void => {
    if (length > 0) immutable.push([start, start + length, what]);
  };
  const addMutable = (descriptorOffset: number, what: string): void => {
    const start = view.getUint32(descriptorOffset + FIELD_DESCRIPTOR_OFFSET.STRS_OFFSET, true);
    const sealedLen = view.getUint32(descriptorOffset + FIELD_DESCRIPTOR_OFFSET.SEALED_LEN, true);
    mutable.push([start, start + sealedLen, what]);
  };

  // Connection records: each field's slot is mutable; target, visible map, filter
  // indices and the field-name table are immutable regions read back to callers.
  const connRecords = Math.floor(conn.length / CONN_RECORD_BYTES);
  for (let i = 0; i < connRecords; i += 1) {
    const at = connRecordOffset(conn.offset, i);
    addImmutable(
      view.getUint32(at + CONN_OFFSET.TARGET_OFFSET, true),
      view.getUint32(at + CONN_OFFSET.TARGET_LENGTH, true),
      `the target of the connection at ${at}`,
    );
    addImmutable(
      view.getUint32(at + CONN_OFFSET.VISIBLE_OFFSET, true),
      view.getUint32(at + CONN_OFFSET.VISIBLE_LENGTH, true),
      `the visible map of the connection at ${at}`,
    );
    addImmutable(
      view.getUint32(at + CONN_OFFSET.FILTERS_OFFSET, true),
      view.getUint32(at + CONN_OFFSET.FILTERS_COUNT, true) * 4,
      `the filter indices of the connection at ${at}`,
    );
    // `assertEntirelySealed` has already bounded `fieldCount` at CONN_MAX_FIELDS
    // and read every descriptor; walking the name table here is bounded work.
    const fieldCount = view.getUint32(at + CONN_OFFSET.FIELD_COUNT, true);
    const fieldNamesOffset = view.getUint32(at + CONN_OFFSET.FIELD_NAMES_OFFSET, true);
    addImmutable(
      fieldNamesOffset,
      fieldNamesSpan(view, bytes.byteLength, fieldNamesOffset, fieldCount),
      `the field-name table of the connection at ${at}`,
    );
    for (let f = 0; f < fieldCount; f += 1) {
      addMutable(fieldDescriptorOffset(at, f), `field ${f} of the connection at ${at}`);
    }
  }

  // Group records: the private-key scratch is mutable; each wrapped bucket entry
  // is immutable, and so is a version 2 group's public half — `publicKey()` is
  // the HKDF salt of every open and is printed by tools.
  for (let g = 0; g < grup.count; g += 1) {
    const at = grupRecordOffset(grup.offset, g);
    if (keysInArena) {
      addImmutable(
        view.getUint32(at + GRUP_V2_OFFSET.PUBLIC_OFFSET, true),
        view.getUint32(at + GRUP_V2_OFFSET.PUBLIC_LENGTH, true),
        `the public half of group ${g}`,
      );
    }
    const bucketOffset = view.getUint32(at + GRUP_OFFSET.BUCKET_OFFSET, true);
    const bucketCount = view.getUint32(at + GRUP_OFFSET.BUCKET_COUNT, true);
    for (let e = 0; e < bucketCount; e += 1) {
      const entryOffset = bucketEntryOffset(bucketOffset, e);
      if (entryOffset < 0 || entryOffset + BUCKET_ENTRY_BYTES > bytes.byteLength) {
        throw new BundleFormatError(`a bucket entry of group ${g} runs past the buffer`);
      }
      addImmutable(
        view.getUint32(entryOffset + BUCKET_ENTRY_OFFSET.WRAPPED_OFFSET, true),
        view.getUint32(entryOffset + BUCKET_ENTRY_OFFSET.WRAPPED_LENGTH, true),
        `the wrapped half of a bucket entry of group ${g}`,
      );
    }
    addMutable(at + GRUP_OFFSET.PRIVATE_DESCRIPTOR, `the private half of group ${g}`);
  }

  // Filter arguments are immutable. `assertSectionExact` has pinned FILT, so every
  // entry offset here is in-bounds.
  for (let f = 0; f < filt.count; f += 1) {
    const at = filtEntryOffset(filt.offset, f);
    addImmutable(
      view.getUint32(at + FILT_ENTRY_OFFSET.ARGS_OFFSET, true),
      view.getUint32(at + FILT_ENTRY_OFFSET.ARGS_LENGTH, true),
      `the arguments of filter ${f}`,
    );
  }

  if (mutable.length === 0) {
    return;
  }
  if (strs === undefined) {
    throw new BundleFormatError("a bundle with sealed fields must carry a STRS section");
  }
  const strsStart = strs.offset;
  const strsEnd = strs.offset + strs.length;

  // Sorted by start; because mutable slots must end up pairwise disjoint, this is
  // also their order by end, which is what lets the immutable sweep binary-search.
  mutable.sort((a, b) => a[0] - b[0]);
  for (let i = 0; i < mutable.length; i += 1) {
    const [start, end, what] = mutable[i] as Region;
    if (start < strsStart || end > strsEnd) {
      throw new BundleFormatError(`${what} is a writable slot that lies outside the STRS arena`);
    }
    if (i > 0) {
      const previous = mutable[i - 1] as Region;
      if (previous[1] > start) {
        throw new BundleFormatError(
          `${what} overlaps ${previous[2]}: two writable slots share bytes`,
        );
      }
    }
  }

  for (const [start, end, what] of immutable) {
    // First mutable slot whose end is past `start`; anything earlier cannot reach
    // into `[start, end)`.
    let lo = 0;
    let hi = mutable.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if ((mutable[mid] as Region)[1] > start) hi = mid;
      else lo = mid + 1;
    }
    const candidate = mutable[lo];
    if (candidate !== undefined && candidate[0] < end) {
      throw new BundleFormatError(
        `${what} overlaps ${candidate[2]}: a writable slot would be read back as this value`,
      );
    }
  }
}

/**
 * The byte length of a self-delimiting field-name table: `count` runs of a
 * `u16` length prefix and its bytes. Bounded against the buffer so a forged
 * count or length is a refusal, not an out-of-bounds read.
 */
function fieldNamesSpan(
  view: DataView,
  bufferLength: number,
  start: number,
  count: number,
): number {
  let cursor = start;
  for (let i = 0; i < count; i += 1) {
    if (cursor + 2 > bufferLength) {
      throw new BundleFormatError("a field-name table's length prefix runs past the buffer");
    }
    cursor += 2 + view.getUint16(cursor, true);
    if (cursor > bufferLength) {
      throw new BundleFormatError("a field name runs past the buffer");
    }
  }
  return cursor - start;
}

/** The slot count implied by the INDX section, validated once, at load. */
function indexSlots(indx: SectionEntry): number {
  if (indx.length % INDEX_SLOT_BYTES !== 0) {
    throw new BundleFormatError(
      `the index is not a whole number of ${INDEX_SLOT_BYTES}-byte slots`,
    );
  }
  const slots = indx.length / INDEX_SLOT_BYTES;
  if (slots === 0 || (slots & (slots - 1)) !== 0) {
    throw new BundleFormatError(`the index slot count must be a power of two, got ${slots}`);
  }
  return slots;
}

/**
 * The version's checksum (see `CHECKSUM_BYTES` in `layout.ts`) against the
 * stored one: the body only for versions 1 and 2, the header too for 3.
 *
 * The comparison is constant-time out of habit rather than necessity: the digest
 * is unkeyed and public, so this detects truncation and corruption and is not an
 * authenticity control.
 */
async function verifyChecksum(bytes: Uint8Array, version: number): Promise<boolean> {
  const found = await bundleChecksum(unshared(bytes), version);
  const stored = bytes.subarray(HEADER_OFFSET.CHECKSUM, HEADER_OFFSET.CHECKSUM + CHECKSUM_BYTES);
  return timingSafeEqual(found, stored);
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/**
 * A malformed id is a miss, not a throw.
 *
 * The id arrives from a request. A shard must refuse it exactly the way it
 * refuses an id that simply is not here, or the shape of the failure becomes the
 * oracle the index was designed not to be.
 */
function tryParseUuid(connectionId: string): Uint8Array | undefined {
  try {
    return parseUuid(connectionId);
  } catch {
    return undefined;
  }
}

/**
 * The bundle, as a region Web Crypto will accept.
 *
 * Web Crypto refuses a `SharedArrayBuffer`, and so does this: the buffer is
 * mutated in place by every write-back, and a digest over bytes another thread
 * can change underneath it would mean nothing anyway.
 */
function unshared(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const { buffer } = bytes;
  if (!(buffer instanceof ArrayBuffer)) {
    throw new BundleFormatError("a bundle cannot be read from a SharedArrayBuffer");
  }
  return new Uint8Array(buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * Copy a few dozen bytes into an `ArrayBuffer`-backed view.
 *
 * Web Crypto's `BufferSource` excludes `SharedArrayBuffer`, and a plain
 * `Uint8Array` cannot prove it is not backed by one. Only the decoy's
 * associated data goes through here, so the copy is free and the alternative
 * would be a cast.
 */
function copyOf(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

/** Canonical 8-4-4-4-12. */
function formatUuid(uuid: Uint8Array): string {
  const hex = hexEncode(uuid);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
