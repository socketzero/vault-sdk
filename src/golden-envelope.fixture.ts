/**
 * A second, independent writer of the X-Wing envelope, for the golden vector.
 *
 * It does not import `envelope.ts`, `hybrid-kem.ts` or `encoding.ts`: the KEM
 * is noble's derandomised X-Wing, the AAD and the base64 are spelled out here,
 * and only HKDF and AES-GCM come from Web Crypto. If it and `open` agree on a
 * frozen envelope, the construction is the one written down, not merely one
 * the SDK agrees with itself about:
 *
 *     (ss, kem_ct) = X-Wing.EncapsulateDerand(group_pub, eseed)
 *     key          = HKDF-SHA256(ikm=ss, salt=kem_ct || group_pub, info="socket0/v2", 32)
 *     ct || tag    = AES-256-GCM(key, nonce, plaintext, aad)
 *     envelope     = "xwing-hkdf-aesgcm:" + b64(kem_ct || nonce || ct || tag)
 */

import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";

/** Every input of the golden envelope, fixed. */
export const GOLDEN = {
  /** 0x00..0x1f. */
  seed: Uint8Array.from({ length: 32 }, (_v, i) => i),
  /** 0x40..0x7f: ML-KEM coins, then the X25519 ephemeral scalar. */
  eseed: Uint8Array.from({ length: 64 }, (_v, i) => 0x40 + i),
  /** 0xa0..0xab. */
  nonce: Uint8Array.from({ length: 12 }, (_v, i) => 0xa0 + i),
  plaintext: new TextEncoder().encode("socket0 golden hybrid envelope"),
  /** The connection the field belongs to, as its sixteen UUID bytes. */
  connectionUuid: Uint8Array.from([
    0x01, 0x8f, 0x2a, 0x3b, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
  ]),
  fieldName: "password",
} as const;

function concat(...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** `u32be(len(a)) || a || u32be(len(b)) || b`, by hand. */
export function goldenAssociatedData(): Uint8Array<ArrayBuffer> {
  const name = new TextEncoder().encode(GOLDEN.fieldName);
  const lengths = new Uint8Array(8);
  const view = new DataView(lengths.buffer);
  view.setUint32(0, GOLDEN.connectionUuid.length);
  view.setUint32(4, name.length);
  return concat(lengths.subarray(0, 4), GOLDEN.connectionUuid, lengths.subarray(4), name);
}

/** The group's X-Wing public half, from noble. */
export function goldenPublicKey(): Uint8Array {
  return ml_kem768_x25519.getPublicKey(GOLDEN.seed);
}

/** Compute the golden envelope from scratch. */
export async function computeGoldenEnvelope(): Promise<string> {
  const subtle = globalThis.crypto.subtle;
  const publicKey = goldenPublicKey();
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey, GOLDEN.eseed);
  const ikm = await subtle.importKey("raw", concat(sharedSecret), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: concat(cipherText, publicKey),
      info: new TextEncoder().encode("socket0/v2"),
    },
    ikm,
    256,
  );
  const key = await subtle.importKey("raw", bits, "AES-GCM", false, ["encrypt"]);
  const sealed = await subtle.encrypt(
    { name: "AES-GCM", iv: concat(GOLDEN.nonce), additionalData: goldenAssociatedData() },
    key,
    concat(GOLDEN.plaintext),
  );
  const payload = concat(cipherText, GOLDEN.nonce, new Uint8Array(sealed));
  let binary = "";
  for (const byte of payload) binary += String.fromCharCode(byte);
  return `xwing-hkdf-aesgcm:${btoa(binary)}`;
}

/**
 * The golden envelope, frozen 2026-12-17 from `computeGoldenEnvelope` (Node
 * 25.2.1 and Node 24.24.0 agreed byte for byte). A change to either writer, or
 * to `open`, that alters the construction fails against this literal.
 */
export const GOLDEN_ENVELOPE = `xwing-hkdf-aesgcm:${[
  "MywkjsrHdKW54otwGFZbfge1dzO45opDIISzm5Ih5JcAPShxpoX5BaB/lMm2Iwl3r+HVsBw7HoxNMr5GbYEq6UbC",
  "Xi04U/xEtNp0es1NCghZ3JpUSMN1A4jFLsjBnx4fmxyJjSUz/P8xdZChWJwJeYPx3h14zvBA9QyBJ2WyxuD1P6lx",
  "Truu8M1Iy4PtwPbHj8oF1SVDn9CPtbLAzMHn2QDrIk91sTRixuTXuqv7EWKYPBHuQmmzP5faxannpr+GwnF4zyN+",
  "qHJbJ9rha61L9qXfTZX4uLBwb2agSQm8ADD0EUyCxyD4quuTIs+5XQR8WV0NBx6ycxEI2xygCKcUjiTVeykZfs7c",
  "JijQmBl/VFG93VoQb7b1ydx5hqsskTBKyxgmvejNW7xBCvBCr4b03AwZTQ5abuEbytkWC7grDSYEKuYIp+DOBkKo",
  "+sEsR3aDzuCyssqScH8jkbQzE2LJDoAUvpV+H2VfBqx28H60jMemWhSyvgvmeGXUYcJiLJHcTnMjHxINc2IfzF5F",
  "qbVeiTxhXtvYMId5hxpUFmdCOSohmAeDMXR2RE6bkxpokAdt0Rl0DC/KGfm0fVU5EI5Sai/Vs+X6aeckv2bBHJ8D",
  "oMVdv1aOyoL0JGn6I+EyZD12/9PAJhuwLeoeepxBOPHCLHQNyI1YSrVp9/i+XxqpD5NMsQMBXUvK1BpbhXsGuRdm",
  "3rJlX6ZUglAeKbEi+YYsK1P48x4Xl7k+e86ggrwcYu6nDVPcT03nRjtiYig9BoRrJ/cNBpWYwRFRTeHWYOd+Acvj",
  "C2FYLtb5gyhK/lPl2E49yWI95Q7BDFIIUEQjLunMOLahFiuSe1xcg/6tWsC7LEgsQmA8fK24CqsiSKwPy96ReG5Y",
  "iFh93516COIYL3yUsewNIqYzjfmYW+uRf32zi/AvXFVO585MEb9DKHKr0rbU+jTpkLUpDIjMGStHCBkHI0xt8Mjo",
  "+7eJEqtC50FulYnj0OjJ5yOQ7Ic4llfj81YMYjYduOINRvnWtdzQ32IJ4RksMPEQnUWmaWYHJvEYgwuPAUH5wLV1",
  "j2WivPFiMr3mF2gM6J/Gwl1aHtljU7N4A/5raSapl76eAXHd2l0SM3kLKC45CL4bgO52LSRh4G4zXv0A0WACehoQ",
  "FZPGEAmkSY+if3S73oXaVbWrgJLKPP8jH3TvTUFBMz7NJFj9jg9toB4wkhSr0O1ufDg+oLEcWnkjuCFAbQLeU5AW",
  "KvdN2mMlGR7usuJt8zh30pFpelT8A2HfxMlaK57JsF1rzyW6z0gv8uw4LDl/YCSATzvRPX9AyZvDZmprx3KOMnp6",
  "7teCVnokIWUCwfUrsQpBHOcZK+ktn2J8YOGlXKtItXdx7YNGospedEiwb+HjwBCoJ9nKtCEibQGVjNDUB74jvsLr",
  "jl42KGibu9EZA++4nCPgjH1bJOSs2k8Va2KVeddlPmdnXdV07XeJMQs9LnaB83kLRmx3OxUh/s82V3lYNx6lL6Ch",
  "oqOkpaanqKmqqylArAFkxO7A/wV5ZYXByhyGbscopR783v2LqQXAXdkQCOPYBekfmz+wm/MFZuY=",
].join("")}`;
