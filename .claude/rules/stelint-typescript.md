---
paths:
  - "**/*.ts"
  - "**/*.tsx"
  - "**/*.mts"
  - "**/*.cts"
---
<!--
stelint 0.9.0 wrote this file. Do not change it. `stelint update` writes
it again from the text of the installed stelint. Write the rules of this
project in stelint-project.md.
-->

# TypeScript documentation

This file gives the rules for the comments of each TypeScript file:
`**/*.ts`, `**/*.tsx`, `**/*.mts` and `**/*.cts`. `stelint-prose.md` gives
the rules for each language, and its section "Documentation comments"
applies too.

## Comment kinds

1. The module doc is a `/** */` comment with the tag `@packageDocumentation`.
   stelint also reads a `/** */` comment with `@module`, `@file`,
   `@fileoverview` or `@overview` as the module doc. Write it at the start
   of the file.
2. An item doc is a `/** */` comment directly above an item. These are the
   items:
   - a declaration or an `export` statement
   - a member of a class, an interface, an object type or an enum
   - a property of an object
   - a parameter of a function.

   Write an item doc above the decorators of its item.
3. Each other comment is a comment that is not documentation, for example a
   `//` comment in a function.

## Doc comments

4. Start an item doc with a sentence that tells the task of the item. Do
   not start it with the name of the item.
5. Write a link to each item that the documentation tool can find with
   `{@link}`, for example `{@link Reader}`. stelint reads `{@link Reader}`
   as code. In `{@link Reader | the reader}`, stelint reads the text after
   `|` as prose.
6. Write the tag `@param`, the name of the parameter, `-` and the text. An
   example is `@param count - The number of files.` stelint reads the tag,
   the name and the `-` as code.
7. Do not write the type of a parameter in braces, because TypeScript gives
   it.
8. Write `@returns` for the value of a function. Write `@throws` for each
   error of the function.
9. Put each block tag at the start of a line. A block tag starts a new
   paragraph. Write the text of the tag after it, as one or more sentences.

## Markup

stelint reads each TypeScript comment as Markdown with the tags of TSDoc,
also a comment that is not documentation.

10. Put a code example after `@example`, between two lines ```` ``` ````.
    stelint does not read the text of an `@example` section.
11. A tag without text, for example `@internal` or `@beta`, is not prose.
    Put it on a line without other text. stelint also does not read the
    text of `@category`, `@group`, `@since` and the other tags of code.
12. stelint reads `undefined` and `null` as code in each comment.
13. Do not start a line of prose with `@`. stelint reads each word with `@`
    at the start of a line as a block tag.

## Text that stelint does not read

14. A comment for a tool is not prose, for example `// @ts-expect-error`,
    `// eslint-disable-next-line` or `/// <reference path="a.d.ts" />`.
    Write the cause of the comment in a different comment line.
15. stelint does not read a license header above the first code of the
    file.
