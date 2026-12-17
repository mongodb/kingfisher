---
title: "Moving to Kingfisher v2.0.x"
description: "What changes when Kingfisher adopts Betterleaks as its default rule catalog."
---

# Moving to Kingfisher v2.0.x

Version 2 moved most built-in detectors from Kingfisher’s 1.x catalog to
[Betterleaks](https://github.com/betterleaks/betterleaks) and selected Veles detectors.
Review saved selectors and compare coverage before switching a CI job to v2.

## What changes

- Current builds embed a prepared rule bundle. Ordinary builds and scans need no
  rule downloads. Maintainers refresh the bundle from pinned upstream sources.
- Look for built-in IDs under `betterleaks.` and `veles.`. A few first-party
  exceptions still use `kingfisher.`.
- Keep loading custom Kingfisher YAML and Betterleaks TOML with `--rules-path`.
  Custom TOML IDs receive a `custom.` prefix. Existing rule files need no edits.

## Migrating rule selectors

Check the selected rules without scanning files or contacting providers.

```bash
kingfisher scan . --rule kingfisher.aws.1 --preview
kingfisher scan . --rule betterleaks.aws --preview
kingfisher rules list --rule betterleaks.aws --no-update-check
```

For `--rule`, `--exclude-rule`, `rules.enabled` and `rules.disabled`, Kingfisher
tries loaded IDs first. If no rule matches a known legacy selector, the CLI warns
and resolves it to the replacement family. For example, `kingfisher.aws.1`
selects the `betterleaks.aws` family. To select one detector, use its exact
current ID, such as `betterleaks.aws-access-token`.

Review the [alias table](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/legacy-rule-aliases.yml)
when migrating. A test checks that its targets resolve. Replacement families can
differ from the original detector in coverage, validation and revocation support.
If there is no known replacement, the scan fails unless you load the original
rules with `--rules-path`.

To add a shared built-in detector, contribute to Betterleaks. For a project-specific
detector, see [Custom Rules](../rules/overview.md).
