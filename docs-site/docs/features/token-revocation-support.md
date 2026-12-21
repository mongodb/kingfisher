---
title: "Token Revocation Support"
description: "Understand the relationship between Betterleaks detectors and Kingfisher's operational revocation capabilities."
---

# Token Revocation Support

Kingfisher ships **55 direct revocation bindings** across **603 built-in rules**.
Check the **Revocation** column in the [built-in catalog](../rules/builtin-rules.md)
for an exact rule ID, then review the [provider limits and required inputs](../features/revocation.md).
An accepted leak report may still need follow-up with the provider.

- Imported detector IDs can have actions in the
  [capability overlay](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/imported-rules-capabilities.yml).
  Reviewed actions take precedence over imported Betterleaks v2 `revoke` expressions.
- Some [bundled first-party rules](https://github.com/mongodb/kingfisher/tree/main/custom-rules/llm-providers/) define their
  own actions.
- Custom YAML supports `Http`, `HttpMultiStep`, `Betterleaks`, `AWS`, and `GCP`.
  Custom Betterleaks TOML supports `revoke` expressions. See the
  [rule authoring guide](../rules/overview.md#revocation).

Only an explicit CLI or SDK revocation request runs these actions. Scanning
and validation never revoke credentials. Existing YAML and TOML rules keep
their primary actions without edits.
