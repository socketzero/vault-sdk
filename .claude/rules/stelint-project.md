# The rules of this project for comments and documents

`stelint-prose.md` gives the rules for the comments and the Markdown
documents of each project that uses `stelint`. This file gives the rules of
this project. If a rule of this file does not agree with `stelint-prose.md`,
obey this file.

The project changes this file. `stelint update` does not change it.

## The reader

The reader knows TypeScript and the cryptography of Web Crypto: X25519,
AES-GCM and HKDF. The reader does not know this project.

## The words of the field

`.stelint/words/cryptography.toml` holds the words of cryptography and of
TypeScript, for example "encrypt" and "cipher". `.stelint/words/compliance.toml`
holds the words of the certification documents. The terms of this project
are in `.stelint/dictionaries/`.

## The baseline

CI has no ASD-STE100 word list, because its copyright does not let the
project publish it. Thus CI turns off the rule `vocabulary`.

1. `stelint-baseline.json` holds the diagnostics of the text before stelint,
   without the rule `vocabulary`.
2. Give each baseline command to `scripts/stelint-ci.sh`, not to `stelint`.
   The script uses the configuration of CI:
   - check: `scripts/stelint-ci.sh --baseline stelint-baseline.json`
   - write: `scripts/stelint-ci.sh --write-baseline stelint-baseline.json`
3. Run `stelint <files>` on each file that you change. Correct the
   diagnostics of the rule `vocabulary` in each sentence that you change.

## The names

Keep the names of the standards: X25519, X-Wing, ML-KEM-768, AES-GCM and
HKDF. K0, K1 and K2 are the names of the three keys of a key group.

## The commit messages

The commit messages obey Conventional Commits. stelint does not check them.
