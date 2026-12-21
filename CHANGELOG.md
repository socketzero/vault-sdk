# Changelog

## [0.8.1](https://github.com/socketzero/vault-sdk/compare/v0.8.0...v0.8.1) (2026-12-21)


### Bug Fixes

* **registrar:** trim trailing slashes in linear time; add CONTRIBUTING and a PR template ([#52](https://github.com/socketzero/vault-sdk/issues/52)) ([51784b9](https://github.com/socketzero/vault-sdk/commit/51784b9ac15f75c644787f2ee541b7b42759c1fe))


### Documentation

* add FIPS and post-quantum statements ([#48](https://github.com/socketzero/vault-sdk/issues/48)) ([d553547](https://github.com/socketzero/vault-sdk/commit/d55354778c4986e679b1bb3f65508caaabdd5944))
* **certification:** bring the ladder statuses up to date (2026-12-21) ([#53](https://github.com/socketzero/vault-sdk/issues/53)) ([b4d7af5](https://github.com/socketzero/vault-sdk/commit/b4d7af5481e86b465046f2970fd9b1b48e4fac29))
* **certification:** row 10 states the narrow FIPS claim; rows 10 and 11 done ([#50](https://github.com/socketzero/vault-sdk/issues/50)) ([4afbadc](https://github.com/socketzero/vault-sdk/commit/4afbadc114a366d50194826b57513718dccab86e))

## [0.8.0](https://github.com/socketzero/vault-sdk/compare/v0.7.0...v0.8.0) (2026-12-20)


### ⚠ BREAKING CHANGES

* **bundle:** writeBundle emits bundle version 3 by default, which readers before this release refuse with UnsupportedBundleVersionError. Upgrade every reader first, or pass header.version 1 until then.

### Features

* **bundle:** bundle version 3, a checksum that covers the header ([#31](https://github.com/socketzero/vault-sdk/issues/31)) ([#32](https://github.com/socketzero/vault-sdk/issues/32)) ([0350513](https://github.com/socketzero/vault-sdk/commit/035051360c2f673e59815209f0b777f2b3f0b239))


### Bug Fixes

* **envelope:** refuse an all-zero X25519 shared secret in the SDK ([#33](https://github.com/socketzero/vault-sdk/issues/33)) ([#34](https://github.com/socketzero/vault-sdk/issues/34)) ([dd91a9a](https://github.com/socketzero/vault-sdk/commit/dd91a9a12f17de9cefc12b52c9b864a62884b747))


### Documentation

* add SECURITY.md with a private reporting path ([#19](https://github.com/socketzero/vault-sdk/issues/19)) ([#20](https://github.com/socketzero/vault-sdk/issues/20)) ([626c236](https://github.com/socketzero/vault-sdk/commit/626c236795deba15c39700ba609ccba35702dc93))
* **readme:** link the promo video (16) ([#17](https://github.com/socketzero/vault-sdk/issues/17)) ([3880c99](https://github.com/socketzero/vault-sdk/commit/3880c99abacf083741118ba52e23fe649db689c3))
* **readme:** shorter README with security badges ([#35](https://github.com/socketzero/vault-sdk/issues/35)) ([#38](https://github.com/socketzero/vault-sdk/issues/38)) ([9fb201e](https://github.com/socketzero/vault-sdk/commit/9fb201e475af74e0b0b3b7acc175f274ad825c18))

## [0.7.0](https://github.com/socketzero/vault-sdk/compare/v0.6.0...v0.7.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* sealRecovery(k1, k0Public, groupId) now needs a fourth argument, { algorithm }. rotateGroup with an empty field list needs { algorithm } as its seventh argument. Calls with fields are unchanged.

### Features

* opt-in X-Wing post-quantum envelope and bundle version 2 ([#14](https://github.com/socketzero/vault-sdk/issues/14)) ([ee6cc3c](https://github.com/socketzero/vault-sdk/commit/ee6cc3c3ac2ff3de29390f2d411dad11c4bbe357))

## [0.6.0](https://github.com/socketzero/vault-sdk/compare/v0.5.0...v0.6.0) (2026-11-12)


### ⚠ BREAKING CHANGES

* **remove-key:** CommitRotationRequest.challenge_nonce is replaced by challenge_proof; socket0-api#42 must verify the HMAC instead of comparing the nonce digest.

### Features

* **remove-key:** removeKey orchestration over rotateGroup ([#11](https://github.com/socketzero/vault-sdk/issues/11)) ([0b50a0d](https://github.com/socketzero/vault-sdk/commit/0b50a0d8d96f4e4fae7a03405104f92094879509))

## [0.5.0](https://github.com/socketzero/vault-sdk/compare/v0.4.0...v0.5.0) (2026-11-11)


### Features

* **bootstrap:** browser key-group bootstrap — reserve, generate, wrap, register ([#9](https://github.com/socketzero/vault-sdk/issues/9)) ([0778eda](https://github.com/socketzero/vault-sdk/commit/0778edab0694cdded502f0ffabeb6b0cfdb5a233))

## [0.4.0](https://github.com/socketzero/vault-sdk/compare/v0.3.1...v0.4.0) (2026-10-06)


### Features

* group recovery key K0 - sealRecovery, openRecovery, rotateGroup recovery entry ([bb5ebbe](https://github.com/socketzero/vault-sdk/commit/bb5ebbe2f51a474a8ead3c7f3cf9ba10a93eb2c7))


### Documentation

* **bundle:** layout comments state the real capacity bound and FILTERS_OFFSET target ([f1e946d](https://github.com/socketzero/vault-sdk/commit/f1e946d907e173acac0ab5197b9c773d43ef4f84))

## [0.3.1](https://github.com/socketzero/vault-sdk/compare/v0.3.0...v0.3.1) (2026-09-02)


### Performance

* strip comments from the published JS, keep them in the declarations ([98fdefb](https://github.com/socketzero/vault-sdk/commit/98fdefbf18d00053a6d7b44a34fa832fec639925))

## [0.3.0](https://github.com/socketzero/vault-sdk/compare/v0.2.2...v0.3.0) (2026-09-02)


### ⚠ BREAKING CHANGES

* bundles written by earlier builds are not readable, and their envelopes cannot be opened, because the identity bound into every AAD changed. Nothing had shipped on this format.

### Features

* bind the connection UUID, drop the shard from the format ([53d1278](https://github.com/socketzero/vault-sdk/commit/53d12789fb2d42b23258f283fafd5a4a9d482c05))


### Bug Fixes

* **ci:** update the consumer check for the new AAD, and de-flake the bench gate ([eff080d](https://github.com/socketzero/vault-sdk/commit/eff080da594d1f6e5fd8649707abc47a8317abf6))
* **test:** make the damaged-bucket corruption actually corrupt ([2dc9ea7](https://github.com/socketzero/vault-sdk/commit/2dc9ea7305861b2ae07060d51bd556bdc59e82f7))


### Documentation

* badge row, and a section that earns the zero-dependency one ([eb9d052](https://github.com/socketzero/vault-sdk/commit/eb9d0521856d4e9e39446713e7546c9467323ab5))
* drop shard from the README and link npm, source and the playground ([6d5d335](https://github.com/socketzero/vault-sdk/commit/6d5d335a46d64b8245ba52ec97decf2171c65f74))
* show the playground in the README ([1fcb7ee](https://github.com/socketzero/vault-sdk/commit/1fcb7ee7aac1aeffd6dd91dd9fbbdf7f3fe14f25))

## [0.2.2](https://github.com/socketzero/vault-sdk/compare/v0.2.1...v0.2.2) (2026-09-02)


### Build

* make the package publishable under MIT ([f44271d](https://github.com/socketzero/vault-sdk/commit/f44271d7e6e0b9f26a8c377f46e5760c7e9bce25))

## [0.2.1](https://github.com/socketzero/vault-sdk/compare/v0.2.0...v0.2.1) (2026-09-02)


### Bug Fixes

* **ci:** publish from the release-please workflow, not an on:release one ([033a1da](https://github.com/socketzero/vault-sdk/commit/033a1da3d88b34fce536e62b6836dafb89e97063))

## [0.2.0](https://github.com/socketzero/vault-sdk/compare/v0.1.0...v0.2.0) (2026-09-02)


### Features

* implement the vault SDK and integrate the modules ([a6dbd3c](https://github.com/socketzero/vault-sdk/commit/a6dbd3c843e2097c3bdea4d0d8e05656df55349b))
* integrate the vault SDK fixes and land rotateGroup on the surface ([88ece88](https://github.com/socketzero/vault-sdk/commit/88ece88bf52e15938bc9716933e680dcb76f8d7c))
* **tools:** bundle inspection, s0bundle CLI, e2e lifecycle and tamper tests ([69f782d](https://github.com/socketzero/vault-sdk/commit/69f782d35c3c34d92522de91d27b8d32be5f525a))


### Bug Fixes

* **envelope:** contain the whole derive path in the failure taxonomy ([a6a7af9](https://github.com/socketzero/vault-sdk/commit/a6a7af9352bd102c281566414447910e702510f4))
* **reader:** refuse a bundle whose writable slot aliases anything ([f19b499](https://github.com/socketzero/vault-sdk/commit/f19b499ee9ceb51ecf57630ae98f452193a84c9c))
* **writer:** refuse a connection whose shard differs from the header ([870b877](https://github.com/socketzero/vault-sdk/commit/870b87768568d54387c70d7b80b4af5f6d2b8558))


### Build

* keep test material out of the package, ship auditable sources ([726b37d](https://github.com/socketzero/vault-sdk/commit/726b37d16b7a569ad1a3c4e2b313af1ad2c57cae))
