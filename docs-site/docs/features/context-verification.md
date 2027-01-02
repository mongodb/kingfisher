---
title: "Parser-Based Context Verification"
description: "Understand parser-based verification of contextual secret matches in eligible HTML and CSS files."
---

# Parser-Based Context Verification

Kingfisher checks ambiguous regex matches in **HTML and CSS** against values
extracted from the same blob. For example, a match found only in an HTML comment
can be discarded, while a matching assignment in a `<script>` block can confirm it.
This pass can remove findings but cannot discover secrets the regex scan missed.

## Where It Runs

The CLI matcher calls `maybe_apply_markup_context_gate`
after the SIMD gate and confirmation regex checks, before associating component
matches. Other languages bypass this step. For example, it does not suppress
matches in Python comments or docstrings.

## Gates

The CLI checks four conditions before running the parser.

- The blob is at most 2 MiB.
- The CLI runs without `--turbo`, which disables language detection.
- An HTML or CSS language hint is available.
- At least one match is eligible for verification.

If verification is skipped or the verifier returns an error, this step leaves
the regex matches unchanged. Self-identifying rules, Base64 matches, and
non-UTF-8 secrets bypass verification even when other matches are checked.

## Backends

The [HTML extractor](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/src/context/parser/html.rs)
uses `tl` for attributes and element text. It passes embedded `<script>` blocks
to the JavaScript lexer and `<style>` blocks to the
[CSS extractor](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/src/context/parser/css.rs), which
uses `cssparser` for declaration values and function arguments.

## Verification Model

1. The matcher groups eligible matches by rule and exact secret bytes.
2. The parser streams normalized snippets such as `secret_key = abcd1234`.
3. The matcher runs each pending rule's regex against the snippets. A capture
   that matches the original secret byte for byte confirms every occurrence
   of that value for the same rule in the blob.
4. When extraction completes, the matcher drops any unconfirmed groups.

The check does not compare source offsets. A value confirmed in one assignment
can also retain a duplicate in a comment. Conversely, if extraction completes
without emitting a matching snippet, an eligible hit can be lost even if the
original value was real.
