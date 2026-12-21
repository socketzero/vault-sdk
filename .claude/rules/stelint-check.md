<!--
stelint 0.9.0 wrote this file. Do not change it. `stelint update` writes
it again from the text of the installed stelint. Write the rules of this
project in stelint-project.md.
-->

# Check the prose with stelint

This file tells when to run stelint and how to correct its diagnostics.
`stelint-prose.md` gives the rules of the check.

## When to run stelint

1. Run `stelint` before a commit that changes a comment or a Markdown
   document.
2. To check only some files, give their paths: `stelint src/parser.rs
   README.md`.
3. If `stelint-project.md` gives a baseline file, give it to each check:
   `stelint --baseline <file>`.

## Diagnostics

4. Correct each diagnostic with the level `error` before the commit. The
   exit code 1 tells that the check failed.
5. Read the help text of each diagnostic. It tells how to correct the text,
   and it gives the approved words that can replace a word.
6. If a word is a correct technical noun or technical verb of the project,
   add it to a dictionary with its meaning. Use a dictionary of
   `.stelint/dictionaries/` that applies to each file that uses the word.
   `stelint dictionary find <word>` tells if a dictionary has the word.
7. The message of a diagnostic can tell that the word is a term of a
   dictionary that does not apply. Then do not add the same row to a
   different dictionary. Use a term of the file. If the file writes about
   the same object, move the row to a dictionary that applies to the two
   files.
8. Do not change `.stelint/config.toml` only because stelint reports a
   diagnostic.
9. If stelint reports a new diagnostic, correct the text. Do not write the
   baseline again.
10. After you correct the text of a baseline entry, write the baseline again
    with `stelint --write-baseline <file>`. Then examine the diff of the
    baseline file. It must only remove entries.

## Configuration errors

11. The exit code 2 tells that stelint cannot check the files. Read the
    message on the standard error:

    | Message | Instruction |
    |---|---|
    | No Stanza installation, or different versions of Stanza | Run `stelint model update`. |
    | A writing guide of stelint is not the text of this stelint | Run `stelint update`. |
    | A writing guide of stelint is from a newer stelint | Install the newer stelint. |
    | There is no word list at a path | Tell the person. stelint does not supply the ASD-STE100 word list. |

12. If CI runs stelint, CI must have each word list of
    `.stelint/config.toml` and the Stanza installation.
