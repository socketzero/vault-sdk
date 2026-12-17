/**
 * Cross-module contracts.
 *
 * Invariants that belong to no single module because two modules have to agree
 * on them: the API key display arithmetic, the 60-byte envelope overhead that
 * makes the bundle's in-place write-back fit, the two distinct HKDF info
 * strings, and the header/slot geometry. Each is asserted from the constants
 * the modules actually use, so a unilateral change in one of them fails here
 * rather than in somebody's bundle.
 *
 * This file also constructs every error class in `types.ts`, which is otherwise
 * a module of declarations no single module's tests own.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import * as apiKey from "./api-key.js";
import * as layout from "./bundle/layout.js";
import * as envelope from "./envelope.js";
import * as types from "./types.js";

describe("shared constants", () => {
  it("fixes the API key display shape at 59 characters", () => {
    const { API_KEY_ISSUER_PREFIX, API_KEY_BODY_CHARS, API_KEY_CHECKSUM_CHARS } = apiKey;
    const environmentChars = 4; // "live" and "test" are both four
    const separators = 3;
    expect(
      API_KEY_ISSUER_PREFIX.length +
        environmentChars +
        API_KEY_BODY_CHARS +
        API_KEY_CHECKSUM_CHARS +
        separators,
    ).toBe(apiKey.API_KEY_DISPLAY_LENGTH);
  });

  it("keeps the envelope overhead at exactly 60 bytes", () => {
    expect(envelope.EPHEMERAL_PUBLIC_KEY_BYTES + envelope.NONCE_BYTES + envelope.TAG_BYTES).toBe(
      envelope.ENVELOPE_OVERHEAD_BYTES,
    );
  });

  it("derives key id and wrap key under two different info strings", () => {
    expect(apiKey.HKDF_INFO_KEY_ID).not.toBe(apiKey.HKDF_INFO_WRAP_KEY);
  });

  it("lays the header out in exactly 64 bytes", () => {
    expect(layout.HEADER_OFFSET.CHECKSUM + layout.CHECKSUM_BYTES).toBe(layout.HEADER_BYTES);
  });

  it("keeps index slots at 8 bytes and treats offset 0 as empty", () => {
    expect(layout.INDEX_SLOT_BYTES).toBe(8);
    expect(layout.INDEX_EMPTY_SLOT).toBe(0);
  });
});

describe("errors", () => {
  it("constructs every error class", () => {
    expect(new types.VaultError("x")).toBeInstanceOf(Error);
    expect(new types.ApiKeyFormatError("checksum-mismatch", "x").reason).toBe("checksum-mismatch");
    expect(new types.EnvelopeFormatError("x")).toBeInstanceOf(types.VaultError);
    expect(new types.VaultDecryptionError()).toBeInstanceOf(types.VaultError);
    expect(new types.VaultDecryptionError("x").message).toBe("x");
    expect(new types.BundleFormatError("x")).toBeInstanceOf(types.VaultError);
    expect(new types.UnsupportedBundleVersionError(2, 1).found).toBe(2);
    expect(new types.BundleCapacityError("x")).toBeInstanceOf(types.VaultError);
  });
});

describe("shipped code", () => {
  /** Every `.ts` under src that is neither a test nor a fixture: what `dist` is built from. */
  function shipped(directory: string): string[] {
    return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) return shipped(path);
      return /(?<!\.test|\.fixture)\.ts$/.test(entry.name) ? [path] : [];
    });
  }

  it("never imports the test-only X-Wing, or any crypto but Web Crypto", () => {
    const files = shipped(new URL(".", import.meta.url).pathname);
    expect(files.length).toBeGreaterThan(10);
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      expect(text, file).not.toMatch(/from\s+["']@noble\//);
      expect(text, file).not.toMatch(/from\s+["'](node:)?crypto["']/);
    }
  });
});

describe("the package surface", () => {
  it("exports the hybrid envelope's names", async () => {
    const sdk = await import("./index.js");
    for (const name of [
      "HYBRID_SEAL_ALGORITHM",
      "SEAL_ALGORITHMS",
      "sealAlgorithmOf",
      "HybridKemUnavailableError",
      "webCryptoHybridKem",
      "envelopeOverhead",
      "HYBRID_ENVELOPE_OVERHEAD_BYTES",
      "HKDF_INFO_HYBRID_ENVELOPE",
      "isSealedEnvelope",
      "containsSealedEnvelope",
      "XWING_PUBLIC_KEY_BYTES",
      "XWING_CIPHERTEXT_BYTES",
    ]) {
      expect(sdk, name).toHaveProperty(name);
    }
    expect(sdk.SEAL_ALGORITHM).toBe("x25519-hkdf-aesgcm");
    expect(sdk.ENVELOPE_OVERHEAD_BYTES).toBe(60);
  });
});
