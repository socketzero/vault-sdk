# No dependencies

Back to the [README](../README.md#no-dependencies).

`dependencies`, `peerDependencies` and `optionalDependencies` are all empty, and that is a
security property before it is a packaging one. This package handles private key material,
so every transitive package would be a party that can read it — a supply-chain compromise
anywhere in the tree is a credential exfiltration, not a broken build. There is nothing in
the tree.

The crypto is Web Crypto (`globalThis.crypto.subtle`): no `node:crypto`, no wasm, no
third-party crypto library. `@noble/post-quantum` is pinned as a **dev** dependency, as an
independent X-Wing implementation for the tests; no shipped file imports it and CI asserts
the tarball neither names it nor declares a runtime dependency. That is also why the same build runs at the edge, in Node and
in a browser tab — Vault Playground is the same `dist/` this package publishes.

`sideEffects` is `false` and the package is ESM only, so a bundler drops what a caller does
not import. There is no `postinstall`, `install` or `prepare` script: installing this package
extracts files and runs no code.

The published JS is compiled with comments stripped and the declarations are compiled
separately with comments kept, because `removeComments` is not selective — one setting for
both passes deletes every hover doc a consumer sees, silently. So `dist/*.d.ts` stays the
documentation and `dist/*.js` stays the code. CI asserts both halves; a tarball whose
declarations lost their JSDoc fails the build.

| | packed | unpacked | imported graph | browser bundle |
|---|---:|---:|---:|---:|
| what it is | download | on disk | what `import` reads | minified + gzip |
| size | ~80 kB | ~296 kB | 15 modules | ~23 kB |

The CLI's `dist/cli/*.js` is in that on-disk figure and is never in the import graph — the
`exports` map publishes `"."` and nothing else, so `bin/s0bundle.js` is the only thing that
reaches it.
