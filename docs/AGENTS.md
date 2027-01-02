# AGENTS.md

Guidance for editing documentation under `docs/`.

## Scope

- Applies to `docs/` and all files under it.
- This file overrides broader repository guidance for documentation work in this subtree.

## Source of truth

- Edit source guides here. [prepare-docs.py](../docs-site/scripts/prepare-docs.py) maps them
  to `docs-site/docs/`, adds frontmatter and rewrites links. It also copies the root changelog,
  `llms.txt`, the imported capabilities guide and viewer assets. Check `DOC_MAP` before editing
  a site page directly. Blog posts, comparisons, quick start and the agent guide are site sources.
- The [built-in rules listing](../docs-site/docs/rules/builtin-rules.md) comes from the
  [bundle generator](../tools/rule-bundle/src/main.rs). Follow the [catalog workflow](../AGENTS.md#updating-the-bundled-catalog)
  for detector changes. Editing the rule guide alone needs no bundle update.
- Preserve historical release notes. Verify current claims against the workspace manifests,
  generated rule metadata, CLI help and SDK sources.

## Documentation Conventions

- Prefer concise, task-oriented docs over long narrative prose.
- Use relative links for repo-local documentation (`INSTALLATION.md`, `../README.md`, etc.).
- When adding a new top-level doc that users should discover, link it from the README and [index](INDEX.md).
- Keep command examples consistent with current CLI syntax and option names.
- When documenting output formats, prefer `toon` for agent/LLM-oriented examples unless human-interactive formatting is the point.

## Link Hygiene

- Check local markdown links after substantial doc edits.
- Prefer fixing broken links by creating or restoring the intended target when the topic is still relevant.
- If a document is intentionally removed, update all inbound links in README and related docs in the same change.

## Diagrams

- Keep Mermaid diagrams simple enough to render reliably in GitHub/Cursor markdown viewers.
- Prefer short labels and fewer crossing arrows over exhaustive detail.
- If one diagram becomes hard to read, split it into a small number of focused diagrams.

## Content Alignment

- State backward compatibility explicitly when documenting rule/schema changes: existing
  Kingfisher YAML and Betterleaks TOML rules must work without edits. New HTTP fallback
  execution uses `--fallbacks`; both primary-reuse booleans default to false. Reusing validation
  does not imply revocation reuse. Explain explicit revocation URL replacement and no mutation failover.
- Document CLI `revoke --fallbacks` as validate-to-select followed by one action, without manual
  `VALIDATION_*` variables. Distinguish SDK snapshot-based revocation and unchanged direct-primary defaults.

- Installation flows belong in `INSTALLATION.md`.
- Platform-specific usage belongs in `INTEGRATIONS.md`.
- Advanced runtime flags and tuning belong in `ADVANCED.md`.
- Library embedding guidance belongs in `LIBRARY.md`.
- Rule-authoring and validation schema guidance belongs in `RULES.md`.
- Architecture overviews belong in `ARCHITECTURE.md`.
- Performance, SIMD gating, memory, and binary-size engineering belong in `PERFORMANCE.md`.

## Validation

1. Verify flags with the checkout's CLI, including subcommand-specific `--help`.
   Use synthetic data, `--no-validate` and `--no-update-check` for detection examples.
   For [custom rules](RULES.md#write-and-test-a-detection-rule), check the complete YAML
   and TOML examples, then verify positive and negative fixtures, IDs, captures and exit codes.
2. From the repository root, prepare the site, build as CI does and check the docs tests.

```sh
uv run docs-site/scripts/prepare-docs.py
uv run docs-site/scripts/mkdocs.py build --strict
python3 -m unittest scripts.tests.test_prepare_docs scripts.tests.test_node_sdk_docs
git diff --check
```

3. Review the generated diff and verify relative links and anchors in both source and
   rendered pages. Commit mirrored Markdown with its source. `make docs-build` runs
   preparation and a non-strict build. `make docs-serve` starts a local preview.
