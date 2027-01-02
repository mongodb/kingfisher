---
title: "Source Code Parsing"
description: "Available language parser backends and the scan-time context verification gate for eligible HTML and CSS files."
---

# Kingfisher Source Code Parsing

Kingfisher uses [context verification](../features/context-verification.md) to filter
ambiguous regex hits in **HTML and CSS**. It checks whether a value appears in
an attribute, element text, embedded code, or a CSS declaration.

The [parser module](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/src/context/parser/mod.rs)
provides three kinds of extractors.

- **Handwritten lexers** extract `key = value` pairs from code and configuration files.
- **`tl`** reads HTML attributes and element text. The JavaScript lexer handles
  embedded `<script>` blocks and the CSS extractor handles `<style>` blocks.
- **`cssparser`** tokenizes CSS declarations and function arguments.

Earlier versions linked 17 tree-sitter grammar crates. Removing those grammars
reduced the release binary size. The current extractors recognize selected
patterns and can miss valid assignments.

## How It’s Called

After the initial SIMD gate and confirmation regex checks, the CLI matcher runs
eligible rules against normalized snippets from the parser. It keeps a match
if the same rule captures the same secret bytes in any snippet from the blob.
This step can discard existing hits but cannot add new ones.

## Supported Languages

The `Language` enum includes Bash, C, C++, C#, CSS, Go, HTML, Java, JavaScript,
PHP, Python, Ruby, Rust, TOML, TypeScript, and YAML. Only HTML and CSS trigger
verification during scans. For example, a standalone Python file receives no
comment or docstring filtering from this step.

## When Context Verification Is Not Called

The CLI skips verification for blobs larger than 2 MiB, scans with `--turbo`,
and inputs without an HTML or CSS language hint. Self-identifying rules,
Base64-derived matches, and secrets containing invalid UTF-8 also bypass the
check. Skipping verification leaves the regex matches unchanged.
