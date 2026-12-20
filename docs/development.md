# Development: toolchain and gates

Back to the [README](../README.md).

Node 22+ (developed on v25.2.1, where Web Crypto is on `globalThis`). ESM only, ES2023,
`moduleResolution: "bundler"`. X-Wing is native on Node 24 and needs a `kem` on 22 and 25.

```
npm run typecheck   # tsc --noEmit, strictest practical settings
npm run lint        # biome check .
npm run test        # vitest run
npm run test:cov    # vitest run --coverage, thresholds at 100
npm run check       # typecheck && lint && test:cov
npm run build       # tsc -p tsconfig.build.json -> dist/ with declarations
```

CI runs the suite on Node 22 and 24, fails on 24 if a native X-Wing test was skipped, and runs
`interop/run.mjs`: Node 24 and an exactly pinned workerd seal and open each other's envelopes
and version 2 bundles (`WORKERD_BIN=... node interop/run.mjs` after `npm run build` and
`npm ci --prefix interop`). Official X-Wing test vectors (draft-11, Appendix C) and a frozen
envelope from an independent writer pin the format.

Coverage thresholds are 100% for lines, functions, branches and statements over `src/**`,
excluding tests and the `src/index.ts` barrel. A defect here writes credentials nobody can
ever read, and does it silently; that is what the gate is for.

`any`, `@ts-ignore`, `@ts-expect-error` and coverage-ignore comments are not used and must
not be introduced to make a gate pass.
