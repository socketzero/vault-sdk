# Contributions

This file tells how to tell us about a problem, request a change and send a
change to `@socket0/vault-sdk`.

## Tell us about a problem or request a change

- For a bug or a request, open an issue:
  <https://github.com/socketzero/vault-sdk/issues>.
- For a security problem, do not open an issue. Obey `SECURITY.md`.
- Use test keys and test values only.
- Do not put a key or a credential that is in use in an issue or a PR.

## Send a change

1. Make a fork of the repository and make a branch from `main`.
2. Run `npm ci`. Use Node 22 or a newer version.
3. Make the change. Add a test for each change to the operation of the code.
4. Run `npm run check`. It runs the type check, `biome` and the tests. The
   coverage of the tests must stay at 100%.
5. Open a PR to `main`. Fill in the PR template.

## The rules of the code

- Do not use `any` or `@ts-ignore`. The compiler runs in strict mode.
- All cryptography goes through Web Crypto. Do not add a dependency.
- A change to a path in `.github/crypto-paths.txt` gets the label
  `crypto-relevant`, and a second person examines it more carefully.
- Commit messages obey Conventional Commits, for example
  `fix(envelope): refuse a short nonce`.

## The rules of the documents

The comments and the Markdown documents obey ASD-STE100 Simplified
Technical English. `stelint` checks them in CI. `.claude/rules/stelint-prose.md`
gives the rules, and `.claude/rules/stelint-project.md` tells how to run the
check.

## The license

A change that you send has the MIT license of this repository.
