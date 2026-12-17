---
title: "Multi-Step Revocation"
description: "Configure lookup-then-delete HTTP revocation workflows for credentials that require multiple API requests."
---

# Multi-step HTTP revocation

Use `HttpMultiStep` in a Kingfisher YAML rule when a provider requires an
authenticated lookup before it can disable the **same credential**. For a
single request, use `Http`. Scanning and validation never invoke revocation.

## Start with a complete rule

Save the [example deployment token rule](../rules/overview.md#multi-step-revocation) as
`deployment.yml`. It uses a fictional provider and synthetic examples. Check
the rule and its detection examples offline.

```sh
kingfisher rules check --rules-path ./deployment.yml --load-builtins=false \
  --warnings-as-errors --no-update-check
```

This checks rule loading and detection. It does **not** exercise the provider
workflow. Calling `kingfisher revoke` submits the configured action and can
disable a real credential.

## How the example works

1. The first request reads the authenticated token's metadata from a fixed
   origin. The example assumes the provider returns `{"current":{"id":"fixture-key"}}`
   only on success.
2. The `JsonPath` extractor reads `$.current.id` and stores `fixture-key` as
   `TOKEN_ID`. The second request renders `{{ TOKEN_ID | url_encode }}` in its
   path. Keep the origin fixed and use the ID only as a path component.
3. The final `DELETE` must return the provider's documented completion signal,
   HTTP 204 in this example. A response that only queues work cannot establish
   that the credential has been disabled.

**Only the final step evaluates `response_matcher`.** A matcher on the lookup
does not guard the second request. Missing fields and failed extractions stop
the workflow, but a field present in an error response can still be extracted.
For example, `JsonPath` converts a JSON `null` to the string `null`. Check that
the success-only field always contains a usable, unambiguous ID. If you must
branch on status, inspect multiple records, or reject ambiguous targets,
consider an [explicit Betterleaks program](../rules/overview.md#betterleaks-v2-programs).
Omit automated revocation if the API cannot identify exactly one target.

## Request and extraction reference

`revocation.content.steps` takes one or two entries in order. Each step has a
`request`, an optional diagnostic `name`, and an optional `extract` map. The
final request must have a nonempty `response_matcher`. Give extracted variables
distinct uppercase names. The executor uppercases the keys before inserting
them into the Liquid context and rejects attempts to overwrite validated
endpoint variables.

| Extractor | Example configuration | Value |
| --- | --- | --- |
| `JsonPath` | `{type: JsonPath, path: '$.current.id'}` | Object field or numeric array index. No filters or wildcards. |
| `Regex` | `{type: Regex, pattern: 'id=([A-Za-z0-9_-]+)'}` | First capture group in the response body. |
| `Header` | `{type: Header, name: X-Account-ID}` | Named response header. |
| `Body` | `{type: Body}` | Full response text. |
| `StatusCode` | `{type: StatusCode}` | HTTP status as text. Extracting it alone makes no decision. |

## Fallbacks and retries

Existing YAML and TOML rules keep their primary behavior. By default the CLI
revokes directly against the primary configuration. With `revoke --fallbacks`,
the CLI first validates to select one environment. SDK result-based revocation
uses the original validation snapshot. Neither path tries another environment
after a mutation fails.

For [named HTTP fallbacks](../rules/overview.md#ordered-http-fallback-endpoints),
`reuse_primary_validation_logic` and `reuse_primary_revocation_logic` default to
`false` independently. Reusing a multi-step action requires one explicit
`revocation_urls` entry per step, in order. Do not supply `VALIDATION_*` values
manually.

Only a read-only lookup (`GET`, `HEAD`, or `OPTIONS`) can retry an HTTP 429
under `--retries`. The final request is never retried automatically, even if
it uses `GET`. If submission may have succeeded, verify the provider's state
before retrying. Protect debug logs, which may include response content.

## Test the provider contract

Use a controlled mock with synthetic data for both requests. Assert the exact
destination, path, method, and number of requests. Include a successful lookup,
a missing ID, a rejected lookup, an ambiguous response, and a timeout after
submission. Check that failed lookups never issue the mutation and that a lost
response never triggers a second mutation.

The schema lives in `crates/kingfisher-rules/src/rule.rs`. The shared executor
and its tests live in `crates/kingfisher-scanner/src/validation/revocation.rs`.
See [provider requirements](../features/revocation.md) before using a built-in
action.
