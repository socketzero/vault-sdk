/**
 * A version 1 bundle written by the published @socket0/vault-sdk 0.6.0, frozen.
 *
 * Produced 2026-12-17 on Node 25.2.1 from the npm tarball
 * (`npm pack @socket0/vault-sdk@0.6.0`, shasum 60390ae8683b88d14d93ab81a80798d0134b4eb5,
 * integrity sha512-68CBW24NWb9YrcjXLcqzz6dCFtD9zcfIUs+bk3ZMgV1m2+cgy13P93I1tgqOKJJHxFibM8lKDOs0pO1q/pTG/w==)
 * by a script that imported only that package: fixed seeds and API keys,
 * `derivePublicKey`, `wrap`, `seal`, then `writeBundleWithChecksum` twice to
 * confirm the writer is deterministic. The envelopes and wrapped entries are
 * random at sealing time, so they are frozen here as the writer's input.
 *
 * What it proves: version 1 output is byte-identical to what 0.6.0 wrote, and
 * a bundle already in a store still reads and opens.
 */

import type { BundleInput, SealedEnvelope } from "../types.js";

export const GOLDEN_V1_TENANT_ID = "7e57e57e-0000-4000-8000-000000000001";

/** Every group's material, private half and API keys included: test keys only. */
export const GOLDEN_V1_GROUPS = [
  {
    groupId: "11111111-2222-4333-8444-555555555555",
    privateKey: "11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3ea",
    publicKey: "e52b940ad182cfed595624daaaa892f68f14d52c49ae9016b6ab870e080e8300",
    generation: 3,
    apiKeys: [
      "21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa",
      "31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a",
    ],
    bucket: [
      {
        keyId: "3e8e88f09e3d480d277c04c72376778a",
        wrapped: "AQSZEVDcbZgG/BnjHKOO4KZGsnLbOp+Bns/2izKwlSVZkdfTLtE/VQT2n/P7fG523Dyt3cyI1x+m0TwA",
      },
      {
        keyId: "e04314e4b97f1e7c56c60f950395a63e",
        wrapped: "3dGc6svEi/4ESljqe6UnCiTMDYExvieZGCP2HrHdRDkPP6rbY61zK5kGbWjas4WQvbFhaN5ScEC25atU",
      },
    ],
  },
  {
    groupId: "99999999-8888-4777-8666-555555555555",
    privateKey: "41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a",
    publicKey: "1ea1990d2955df102c0fb87a4378b8037d1a7cc12200535b0f58809ff0518465",
    generation: 0,
    apiKeys: ["51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a"],
    bucket: [
      {
        keyId: "a6346db1201ef8beb7ed53a70ce327d0",
        wrapped: "4iWOaIidiTSe+ulLck49x9ZeymiXqsRp0LZ4OuFRZkYaX2Mr8bJWR4x+YekLlSm2xt3Q8FEV/qQS+njs",
      },
    ],
  },
] as const;

/** The writer's connection input, envelopes as 0.6.0 sealed them. */
export const GOLDEN_V1_CONNECTIONS = [
  {
    connectionId: "018f0000-0000-7000-8000-000000000001",
    groupId: "11111111-2222-4333-8444-555555555555",
    target: "https://api.example.test/v1",
    visible: { provider: "example", rate_limit: 10.5, sandbox: true, live: false },
    filters: [0, 1],
    expiresAt: 1800000000000,
    sealed: {
      api_key:
        "x25519-hkdf-aesgcm:wlxTjcIDlxbdaxcgvgqFXYt/Z7DtIayHf/4Jare4OXMh1PQVsiP/IQ7cZG4PfUwe1KQg/W6GL6SBfjFKDVvNPge/xJ6PG6fqoZyNr1SY",
      secret:
        "x25519-hkdf-aesgcm:vR1DDzhYx2kyheaXkVK6FOXll0niun+aES2Yh5EhGmArdf9mF4Yb3MNU80sowPbC6g99Fs0fa2Wm5UgXbnqHSPvBPWhk",
    } as Record<string, SealedEnvelope>,
  },
  {
    connectionId: "018f0000-0000-7000-8000-000000000002",
    groupId: "99999999-8888-4777-8666-555555555555",
    target: "https://api.example.test/v1",
    visible: { provider: "example" },
    filters: [1],
    expiresAt: null,
    sealed: {
      token:
        "x25519-hkdf-aesgcm:oT2UzVnNi2Iudbj7LQiFhjhqiZfDmlrLT1haV++wk0wSX1koeBOPEkqOiqlHt7Dfh4sl3d1xZ9PYdLcuSajdcaP9KZRAEMVG3u4=",
    } as Record<string, SealedEnvelope>,
  },
  {
    connectionId: "018f0000-0000-7000-8000-0000000000a3",
    groupId: "11111111-2222-4333-8444-555555555555",
    target: "https://other.example.test",
    visible: {},
    filters: [],
    sealed: {} as Record<string, SealedEnvelope>,
  },
] as const;

/** The plaintext of every sealed field, by connection, as sealed. */
export const GOLDEN_V1_PLAINTEXTS: readonly Readonly<Record<string, string>>[] = [
  { api_key: "sk_test_golden_one", secret: "s3cr3t-\u00e9" },
  { token: "tok_golden_two" },
  {},
];

/** Filters, args base64. */
export const GOLDEN_V1_FILTERS = [
  { kind: 1, args: "d36FjJM=" },
  { kind: 3735928559, args: "" },
] as const;

export const GOLDEN_V1_HEADER: BundleInput["header"] = {
  version: 1,
  generation: 42n,
  builtAt: 1766000000000n,
};

/** 1811 bytes, SHA-256 5a25774e3fe16b489344e204556e1b9f55a625e9bc5d5292a0705bf359c91b71. */
export const GOLDEN_V1_BUNDLE_BASE64 =
  "UzBCVU5ETEUBAAAAKgAAAAAAAAAAAAAAAHzNLZsBAAAFAAAAFkO1yIDqBXtTUZmyWcnIHOLPyHwjKLZfccncUklORFiQAAAA" +
  "gAAAABAAAABDT05OEAEAAEACAAADAAAAR1JVUFADAADoAAAAAgAAAEZJTFQ4BAAAIAAAAAIAAABTVFJTWAQAALsCAAASAAAA" +
  "AAAAAAAAAAAAAI8BEAEAAAAAjwHQAQAAAACPAZACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABjwAAAABwAIAAAAAAAAAB" +
  "AAAAAIkFAAAbAAAApAUAAD4AAADiBQAAAgAAAABQXBijAQAAAgAAAOoFAAAAAAAA+wUAAE4AAAAAAAAAAAAAAEkGAABFAAAA" +
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABjwAAAABwAIAAAAAAAAACAQAAAIkFAAAbAAAAjgYAABYAAACkBgAA" +
  "AQAAAAAAAAAAAAAAAQAAAKgGAAAAAAAArwYAAEoAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
  "AAAAAAAAAAABjwAAAABwAIAAAAAAAACjAAAAAPkGAAAaAAAAXQQAAAAAAABdBAAAAAAAAAAAAAAAAAAAAAAAAF0EAAAAAAAA" +
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARERERIiJDM4REVVVVVVVV" +
  "5SuUCtGCz+1ZViTaqqiS9o8U1SxJrpAWtquHDggOgwADAAAA8AMAAAIAAAAAAAAA1QQAADwAAAAAAAAAAAAAAJmZmZmIiEd3" +
  "hmZVVVVVVVUeoZkNKVXfECwPuHpDeLgDfRp8wSIAU1sPWICf8FGEZQAAAAAgBAAAAQAAAAAAAABNBQAAPAAAAAAAAAAAAAAA" +
  "Po6I8J49SA0nfATHI3Z3il0EAAA8AAAA4EMU5Ll/HnxWxg+VA5WmPpkEAAA8AAAApjRtsSAe+L637VOnDOMn0BEFAAA8AAAA" +
  "AQAAAFgEAAAFAAAAAAAAAO++rd5dBAAAAAAAAAAAAAB3foWMkwEEmRFQ3G2YBvwZ4xyjjuCmRrJy2zqfgZ7P9osysJUlWZHX" +
  "0y7RP1UE9p/z+3xudtw8rd3MiNcfptE8AN3RnOrLxIv+BEpY6nulJwokzA2BMb4nmRgj9h6x3UQ5Dz+q22OtcyuZBm1o2rOF" +
  "kL2xYWjeUnBAtuWrVAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
  "AOIljmiInYk0nvrpS3JOPcfWXspol6rEadC2eDrhUWZGGl9jK/GyVkeMfmHpC5Uptsbd0PBRFf6kEvp47AAAAAAAAAAAAAAA" +
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGh0dHBzOi8vYXBpLmV4YW1wbGUudGVz" +
  "dC92MQAIAHByb3ZpZGVyBwAAAGV4YW1wbGUBCgByYXRlX2xpbWl0AAAAAAAAJUACBwBzYW5kYm94AQIEAGxpdmUAAAAAAAEA" +
  "AAAHAGFwaV9rZXkGAHNlY3JldMJcU43CA5cW3WsXIL4KhV2Lf2ew7SGsh3/+CWq3uDlzIdT0FbIj/yEO3GRuD31MHtSkIP1u" +
  "hi+kgX4xSg1bzT4Hv8Sejxun6qGcja9UmL0dQw84WMdpMoXml5FSuhTl5ZdJ4rp/mhEtmIeRIRpgK3X/ZheGG9zDVPNLKMD2" +
  "wuoPfRbNH2tlpuVIF256h0j7wT1oZAAIAHByb3ZpZGVyBwAAAGV4YW1wbGUBAAAABQB0b2tlbqE9lM1ZzYtiLnW4+y0IhYY4" +
  "aomXw5pay09YWlfvsJNMEl9ZKHgTjxJKjoqpR7ew34eLJd3dcWfT2HS3Lkmo3XGj/SmUQBDFRt7uaHR0cHM6Ly9vdGhlci5l" +
  "eGFtcGxlLnRlc3Q=";

export const GOLDEN_V1_BUNDLE_SHA256 =
  "5a25774e3fe16b489344e204556e1b9f55a625e9bc5d5292a0705bf359c91b71";
