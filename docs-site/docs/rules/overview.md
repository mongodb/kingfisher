---
title: "Kingfisher Custom Rules"
description: "Write shared or private custom rules in Kingfisher YAML or Betterleaks TOML; contribute generally useful detectors to Betterleaks."
---

# Custom Rules for Kingfisher

To add a detector for your organization, write a rule file and pass it to
`--rules-path`. No rebuild or catalog update is needed. Start with the
[working example](#write-and-test-a-detection-rule) or [give an agent the task](#ask-an-agent-to-add-a-rule).

| Goal | Where to start |
| --- | --- |
| Detect a custom format and test it in one file | [Kingfisher YAML](#write-and-test-a-detection-rule) with inline positive and negative examples |
| Use an existing Betterleaks rule or prepare an upstream contribution | [Betterleaks TOML](#betterleaks-toml) with separate test fixtures |
| Match a key and a nearby secret | [Components and dependencies](#components-and-dependencies) |
| Reduce false positives | [Regex authoring](#regex-authoring), [character requirements](#character-requirements), [checksums](#checksum-intelligence) |
| Extend a detector | [YAML fields](#rule-schema), [validation](#validation-types), [revocation](#revocation), [SDKs](#using-rules-from-the-sdks) |
| Change the catalog shipped with Kingfisher | [Built-in rule contributions](#built-in-rule-contributions) |

## Ask an agent to add a rule

Point the agent at this repository and supply a format specification or a link to
one, the places a token can appear, and examples of near misses. Use **synthetic
values only**. Replace the fictional Acme details in this prompt with your own.

```text
Read AGENTS.md, crates/kingfisher-rules/AGENTS.md and docs/RULES.md.
Check for existing coverage. Add a detection-only Kingfisher YAML rule in
custom-rules/acme/build.yml with ID acme.build-token. The format is a line
assigning ACME_BUILD_TOKEN to acme_bt_ followed by exactly 24 ASCII letters
or digits, including at least one digit. Allow spaces or tabs around "=".
Report only the token. Reject a different variable, a wrong length, and an
all-letter suffix. Include synthetic examples and document the format source.

Run rules check and scan positive and negative fixtures offline with built-ins
disabled. Verify the selected value, rule ID, finding count and exit codes.
Repeat the fixture scan with built-ins to check for overlap. Show the changed
files, test results, limitations and the command to use the rule. Do not
modify the bundled catalog, contact a provider or use real credentials.
```

For a real rule, distinguish documented constraints from heuristics. If the format
is unknown, ask for a specification before inferring a pattern from a masked key.
Keep private packs outside public source control. The existing
[`custom-rules/llm-providers/`](https://github.com/mongodb/kingfisher/tree/main/custom-rules/llm-providers/) directory feeds the
built-in bundle. Put independent packs in their own directory.

## Write and test a detection rule

Save this file as `company.yml` in a scratch directory. The assignment anchors the
match, the parentheses select the secret, and `min_digits` rejects a plausible
lookalike. A single-quoted YAML string preserves regex backslashes.

```yaml
rules:
  - id: acme.build-token
    name: Acme build token
    pattern: '(?m)^[ \t]*ACME_BUILD_TOKEN[ \t]*=[ \t]*(acme_bt_[A-Za-z0-9]{24})[ \t]*\r?$'
    confidence: medium
    pattern_requirements:
      min_digits: 1
    examples:
      - 'ACME_BUILD_TOKEN=acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y'
      - 'ACME_BUILD_TOKEN = acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y'
    negative_examples:
      - 'ACME_BUILD_TOKEN=acme_bt_KXjYWpvNNxSsLdFcRtdmQeAY'
      - 'ACME_BUILD_TOKEN=acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y9'
      - 'ACME_BUILD_TOKEN=acme_bt_short'
      - 'OTHER_TOKEN=acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y'
```

This rule accepts unquoted assignments on their own line. Add cases for quotes,
comments, JSON, or other syntax only if the intended format allows them. In real
YAML rules, include `references` linking to the format specification.

Run these Bash commands from the directory containing the rule. Use the installed
`kingfisher` or build the CLI with `cargo build --locked --bin kingfisher` at the
repository root and use the executable in `target/debug/`.

```bash
kingfisher rules check --rules-path ./company.yml --load-builtins=false \
  --warnings-as-errors --no-update-check

printf '%s\n' 'ACME_BUILD_TOKEN=acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y' > positive.env
printf '%s\n' 'ACME_BUILD_TOKEN=acme_bt_KXjYWpvNNxSsLdFcRtdmQeAY' > negative.env

kingfisher scan ./negative.env --rules-path ./company.yml --load-builtins=false \
  --no-validate --format toon --no-update-check

kingfisher scan ./positive.env --rules-path ./company.yml --load-builtins=false \
  --no-validate --format toon --no-update-check
```

| Check | Expected result | Exit code |
| --- | --- | --- |
| `rules check` | All examples pass | `0` |
| `negative.env` | No findings | `0` |
| `positive.env` | One `acme.build-token` finding with snippet `acme_bt_K2j9Wp4vNx7sLd5cRt8mQe3Y` | `200` |

The nonzero positive result is intentional. In a script with `set -e`, capture
the status before asserting it, for example `status=0`, then
`kingfisher scan … || status=$?`, then `test "$status" -eq 200`. Inspect the
finding too. Use `--format json` to assert `findings[0].rule.id` and
`findings[0].finding.snippet` programmatically. Inspect unredacted values only
on synthetic data.

### Betterleaks TOML

Save this second, independent detector as `team.toml`. It accepts a bare token
with a different prefix and length. The triple single quotes preserve `\b`.

```toml
[[rules]]
id = "acme-token"
description = "Acme token"
regex = '''\b(acme_[A-Za-z0-9]{32})\b'''
secretGroup = 1
```

```bash
kingfisher rules check --rules-path ./team.toml --load-builtins=false --no-update-check
printf '%s\n' 'acme_short' 'acme_k2T3j4M5p6B7v8L9x0Q1n2W3c4R5s6D7' > team.env
kingfisher scan ./team.env --rules-path ./team.toml --load-builtins=false \
  --rule custom.acme-token --no-validate --format toon --no-update-check
```

Expect a missing-examples warning and exit `0` from `rules check`, then one
`custom.acme-token` finding on line 2 and exit `200` from the scan. TOML
does not accept YAML's `examples`, `negative_examples`, or `references` keys.
Keep evidence and test cases alongside the file. Omit `--warnings-as-errors`
when checking TOML. See [Betterleaks v2 programs](#betterleaks-v2-programs)
for optional validation, analysis and revocation.

### Load and troubleshoot a rule pack

Use either format for shared or private packs. Directories are searched
recursively for `.yml`, `.yaml`, and Betterleaks `.toml` files. Keep unrelated
YAML and test inputs outside the rules directory. Repeat `--rules-path` to
combine files or directories.

```bash
# Inspect just the two custom rules.
kingfisher rules list --rules-path ./company.yml --rules-path ./team.toml \
  --load-builtins=false --format json --no-update-check

# Check for overlap with the default catalog on a synthetic fixture.
kingfisher scan ./positive.env --rules-path ./company.yml \
  --no-validate --redact --format toon --no-update-check
```

The combined scan should still report one `acme.build-token` finding and exit
`200`. To use the rule on your project, replace `./project` with the checkout
path. This scans the working tree with the default catalog plus your rule and
redacts the results.

```bash
kingfisher scan ./project --git-history none --rules-path ./company.yml \
  --no-validate --no-update-check --redact --format toon
```

#### Troubleshooting

- **Wrong rule or unknown ID** — YAML IDs are used as written. TOML IDs gain
  `custom.` automatically. Use a unique ID because a custom YAML rule with a
  built-in ID can replace that rule in the CLI. `rules list` supports `pretty`
  and `json`. Direct `validate`, `revoke`, and `blast-radius` commands take
  `--no-builtins` in place of `--load-builtins=false`.
- **Example fails** — `rules check` compiles the rules and tests each example
  against its own rule. At least one candidate must survive capture selection,
  entropy, the built-in safe-list, rule filters and pattern requirements.
  Negative examples must yield none. A positive rejected only by
  `ignore_if_contains` warns for compatibility. `--warnings-as-errors` makes
  that warning fail the check.
- **Check passes but a scan misses** — verify [confidence](#configured-confidence),
  path and keyword restrictions, source prefilters, inline ignores and required
  [components](#components-and-dependencies). To diagnose placeholder filtering,
  use [`scan --no-safe-list --no-validate`](../usage/advanced.md#review-likely-placeholders)
  on a synthetic fixture. The safe-list always applies to `rules check`.
- **Unexpected extra findings** — scan the fixture file alone. Scanning a parent
  directory can pick up examples inside the rules themselves. Compare isolated
  and combined scans for [overlapping rules](#overlapping-rules-and-validation-deduplication).
- **Validation untested** — neither `rules check` nor `scan --no-validate` verifies
  a provider response. Test requests and response classification separately
  with a [controlled mock](#test-the-rule).

## Built-in rule contributions

Inspect the [built-in catalog](../rules/builtin-rules.md) or run
`kingfisher rules list --format json --no-update-check` for the installed binary.
Contribute generally useful detectors and validation improvements to
[Betterleaks](https://github.com/betterleaks/betterleaks). When the pinned catalog
covers a provider, ship only its upstream detectors even if their coverage or
validation differs. See the [first-party exception policy](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/kingfisher-rules.md)
and [bundle maintenance](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/README.md#readable-rule-catalogs).
Veles inputs and the capability overlay are reserved for bundle maintenance.

## Configured confidence

Confidence is fixed per rule. Scans default to `medium`, which includes `high`.
Use `--confidence low` to include all levels. `rules list` and `rules check`
default to `low`. A selected rule can pull in lower-confidence dependencies as
hidden helpers.

The CLI applies `--exclude-rule` before checking a selector's confidence. If all
remaining matches fall below the threshold, an explicit `--rule` fails even
alongside `--rule all`. Fully excluded selectors are ignored.

Legacy `setConfidence(string)` and `filter.setConfidence(string)` calls return
the string unchanged. Rejection filters and association helpers still run.

## Betterleaks v2 programs

Predicate bodies support local `let` declarations and expression sequences; the last
expression supplies the result. Existing YAML/TOML rules need no edits. See the
[cryptographic reference](#cryptographic-authentication) for Kingfisher's extended
`crypto.*` functions, byte encodings and complete authentication examples.

Custom TOML accepts `filter` (discard when true), `validate`, `analyze`, and
`revoke` Expr programs, plus `specificity`, `confidence`, `tags` and `keywords`.
Set `skipReport = true` on a helper and reference its original TOML ID in the
primary rule, for example `components = [{ id = "client-id", within = "2L" }]`.
Kingfisher adds the `custom.` prefix to both IDs during import.

`secretGroup` (also `valueGroup`)
selects a capture by index; omitting it or setting it to `0` uses the first non-empty
capture, or the whole match if none is available. A custom rule can use `path` alongside
`regex` to gate detection by source path, or `path` alone to report the path. Built-ins
exclude path-only detectors.
Unknown TOML keys, invalid component references, and malformed programs fail loading.
Kingfisher-specific extensions, such as the offline `malformedPrivateKey` and
`malformedJwt` filters, should not be used in upstream contributions.
The [built-in catalog](../rules/builtin-rules.md) lists per-rule
**Validation**, **Analysis** (Betterleaks v2 `analyze` and native access-map support),
and **Revocation** support across all bundled rules.

`[extend]` supports `path`, `useDefault`, and `disabledRules`, with at most two
inheritance steps. `path` resolves from the working directory and is mutually exclusive
with `useDefault = true`. Child rules replace inherited rules with the same ID;
base and child global filters and prefilters combine with logical OR. `useDefault`
reads archived Betterleaks source offline and imports it into the custom namespace.

To extend the [TOML detector](#betterleaks-toml), append these fields to the
same `[[rules]]` entry in `team.toml`. The reserved `.invalid` domain represents
a fictional provider. Keep fixture scans offline with `--no-validate`.

```toml
validate = '''
let r = http.get("https://api.example.invalid/v1/me", {"Authorization": "Bearer " + finding.secret});
r.status == 200 && type(r.json?.id) == "string" && r.json.id != ""
  ? {"result": "valid", "analysis": {"id": r.json.id}} : validate.unknown(r)
'''
analyze = '''
{"identity": {"id": string(validation.analysis.id)}, "capabilities": analysis.capabilities({"read": true})}
'''
revoke = '''
let r = http.delete("https://api.example.invalid/v1/tokens/self", {"Authorization": "Bearer " + finding.secret});
r.status == 204 ? {"result": "revoked"} : revoke.unknown(r)
'''
```

Analysis is an explicit access-map operation or SDK call after verified activity.
Private `validation.analysis` evidence is omitted from validation reports.
The `revoke` program runs only through explicit revocation; scanning never executes it.

### Betterleaks validation in Kingfisher YAML

Set `validation.type: Betterleaks` and put the validation program in
`validation.content.expression`. The optional `validation.content.analyze` program
runs during explicit access mapping after the credential is verified active. Use
`blast-radius` for a known credential, `scan --blast-radius` for scan findings, or
an explicit SDK analysis call. These fields correspond to Betterleaks TOML's
`validate` and `analyze`. Each Kingfisher YAML field accepts an Expr source string or
a serialized AST.

This complete example uses a fictional read-only identity API at a reserved
`.invalid` address. The sample token is synthetic. The optional account hint
selects an account at the same fixed endpoint. For this example's API, an empty
hint selects the provider's default account.

```yaml
rules:
  - name: Example account hint
    id: custom.example.acme-account
    visible: false
    pattern: '(?m)^ACME_ACCOUNT[\t ]*=[\t ]*([a-z0-9-]{1,32})[\t ]*\r?$'
    examples:
      - 'ACME_ACCOUNT=fixture-account'

  - name: Example Acme token
    id: custom.example.acme-token
    pattern: '\b(acme_[A-Za-z0-9]{32})\b'
    examples:
      - 'ACME_TOKEN=acme_k2T3j4M5p6B7v8L9x0Q1n2W3c4R5s6D7'
    negative_examples:
      - 'ACME_TOKEN=acme_short'
    depends_on_rule:
      - rule_id: custom.example.acme-account
        variable: ACCOUNT_HINT
        within: "2L"
        optional: true
    validation:
      type: Betterleaks
      content:
        components:
          account_hint: ACCOUNT_HINT
        expression: >-
          let account = components["account_hint"]?.secret ?? "";
          let r = http.get("https://api.example.invalid/v1/me", {
            "Authorization": "Bearer " + finding.secret,
            "Accept": "application/json",
            "X-Acme-Account": account
          });
          r.status == 200 && type(r.json?.id) == "string" && r.json.id != "" &&
            type(r.json?.scopes) == "array" && all(r.json.scopes, type(#) == "string")
            ? {"result": "valid", "metadata": {"id": r.json.id},
                "analysis": {"id": r.json.id, "scopes": r.json.scopes}}
            : r.status == 401 && r.json?.code == "invalid_token"
              ? {"result": "invalid", "reason": "Provider rejected the token"}
              : validate.unknown(r)
        analyze: >-
          let evidence = validation.analysis;
          let scopes = evidence.scopes ?? [];
          {
            "identity": {"id": evidence.id},
            "capabilities": analysis.capabilities({
              "read": "objects:read" in scopes,
              "write": "objects:write" in scopes
            }),
            "metadata": {"scopes": scopes}
          }
```

#### Expression inputs and results

- Use `finding.secret` for the selected credential, `finding.rule_id` for its rule ID,
  and `finding.captures["name"]` for a named capture when a scan supplies one.
- `components` maps an expression alias to the `variable` on a
  [dependency](#components-and-dependencies). In the example, the alias
  `account_hint` exposes `ACCOUNT_HINT` as `components["account_hint"].secret`.
  Associated findings can also supply `components["account_hint"].captures`.
  An absent optional component has no entry. Use `?.` and `??` to handle it.
  Direct CLI checks receive explicitly supplied inputs such as
  `--var ACCOUNT_HINT=fixture-account`.
- Use `env.get("NAME")` for an explicit rule input and
  `env.getOrDefault("NAME", "fallback")` when that input has a safe default.
- Bind intermediate values with `let` and return the final expression. Use
  `if condition { value } else { fallback }` for branches. A pipe such as
  `" scope " | trim()` passes the left value as the first argument.
  `::trim(" scope ")` calls the built-in explicitly. Bind HTTP responses with `let`
  before using them in a comparison chain or an omitted-true-branch ternary
  such as `condition ?: fallback`, which can evaluate an operand twice. The example
  uses optional field access, type guards, and `all` with `#` as the current array element.
  HTTP helpers expose `status`, `json`, `body`, `body_bytes`, and lowercase response
  `headers`. `body` is the response decoded as UTF-8 with invalid bytes replaced;
  `body_bytes` holds the original response bytes, for signed or encrypted payloads.
  A byte-buffer request body (for example from `hex.decode`) is sent unchanged.
  Use `http.get(url, headers)` for read-only probes and `http.post(url, headers, body)`
  when the provider uses a read-only POST. Keep the destination fixed or explicitly allowlisted.

Validation and analysis programs can compute string map keys and use binary literals
such as `b"\x00\xff"`. The `date`, `duration`, `now`, and `timezone` helpers support
time arithmetic within a program.
HTTP header lookups return the first value when a header is repeated. Parenthesize
mixed comparisons, membership tests, and coalescing in shared programs.

#### Betterleaks expression semantics

Use Kingfisher's optional Betterleaks semantics when porting a program that depends
on Go Expr's JSON and map behavior. Add `expr_semantics: betterleaks` inside the
YAML `validation.content` block, or add `kingfisherExprSemantics = "betterleaks"`
to a custom TOML `[[rules]]` entry. The TOML setting is a Kingfisher extension.
Omit it from files loaded directly by Betterleaks.

In this mode, numbers decoded by `fromJSON` or `response.json` are floats, and
`toJSON` emits Go-style indented JSON with HTML escaping. For duplicate keys in a
map literal, the first entry wins. Computed map keys must evaluate to strings.
`len` counts Unicode code points in strings and bytes in binary values.
Private evidence passed from validation to analysis retains its Expr types, so
analysis can call methods on a `date` or index binary data. This setting enforces
the upstream result fields. Use `metadata` for reportable JSON values.

Existing rules keep their current semantics by default. Review any signed or
byte-matched request bodies before enabling the setting because `toJSON` changes
the serialized bytes. For default-mode rules, pass time evidence to analysis as a
formatted string or numeric timestamp.

Return a map with a string `result` and optional `reason`, `metadata`, and `analysis`.
Use `metadata` for a small reportable summary and `analysis` for evidence passed privately
to the analyzer. Keep raw provider responses and credentials out of both maps.
Kingfisher shows these validation outcomes:

| Expr result | Kingfisher outcome |
| --- | --- |
| `valid` | `verified_active`. Require provider-specific proof, such as the expected authenticated response shape. |
| `invalid` or `revoked` | `verified_inactive`. Require a confirmed provider rejection. |
| `skipped` | `skipped`. Use for missing inputs or an unsupported validation route under default Kingfisher semantics. |
| `unknown` or `error` | `unavailable`. Use `validate.unknown(response)` for an unrecognized HTTP response. |
| `needs_validation` | `unavailable` by default. Existing Kingfisher rules can signal verified activity with a top-level `active_*` boolean set to `true`. |

#### Analysis inputs and results

Analysis receives the same finding and components, plus `validation.status`,
`validation.reason`, `validation.metadata`, and `validation.analysis`. Use
`validation.reason ?? ""` if the program supplies no reason. Reuse the private
handoff to avoid duplicate reads. A separate read-only request can retrieve
permissions that validation did not return. The analysis program reports
confirmed grants and leaves the validation outcome intact.

| Analysis field | Shape |
| --- | --- |
| `identity` | Optional object with string fields `id`, `username`, `name`, or `email`. Optional `account` supports string `id` and `name` and a `domains` array of strings. |
| `capabilities` | Optional array of confirmed grants. `analysis.capabilities({...})` selects the true predicates from `read`, `write`, `read_secrets`, `create_credentials`, `manage_users`, and `admin`. |
| `metadata` | Optional public object. `notes` accepts an array of strings for specific caveats. Kingfisher trims notes, drops blank entries, and removes duplicates. It reserves `analysis_error` for runtime diagnostics. |
| `reason` | Optional string under default Kingfisher semantics. For portable caveats, use `metadata.notes`. |

Kingfisher derives access-map severity from confirmed grants. Severity is
`unknown` with no grants, `medium` with `read` alone, and `high` with any other
grant. CLI JSON access-map output includes the normalized fields at
`provider_metadata.betterleaks_analysis`. [Upstream Expr reference](https://github.com/betterleaks/betterleaks/blob/bc75d2b1c15aa90276023ec7fd4c61ef5853af76/docs/config.md#validation-and-credential-analysis).

#### Test the rule

Save the YAML as `acme.yml` and verify matching offline:

```bash
kingfisher rules check --rules-path ./acme.yml --load-builtins=false \
  --warnings-as-errors --no-update-check
```

To exercise live behavior locally, save a copy as `acme-mock.yml` and point its
request URL at a loopback stub. Put the synthetic token in `fixture-token.txt`
and configure the stub to return
`{"id":"fixture-user","scopes":["objects:read"]}` for that credential and verify the
method and headers. The first command checks validation. The second runs validation
and analysis and should report identity `fixture-user` and capability `read`.

```bash
kingfisher validate --rule custom.example.acme-token --rules-path ./acme-mock.yml \
  --no-builtins --no-update-check --format toon \
  --enable-internal-ips-for custom.example.acme-token \
  --var ACCOUNT_HINT=fixture-account - < ./fixture-token.txt

kingfisher blast-radius --rule custom.example.acme-token --rules-path ./acme-mock.yml \
  --no-builtins --no-update-check --format toon \
  --enable-internal-ips-for custom.example.acme-token \
  --var ACCOUNT_HINT=fixture-account - < ./fixture-token.txt
```

Also replay a 401 with `{"code":"invalid_token"}`, a denied or throttled response,
and HTTP 200 with missing identity fields. Expect inactivity only for the documented
rejection. Check that analysis performs no extra request when it uses the handoff.

### Validation response identity metadata

Successful validation can include a small identity summary in the response's
`metadata` object, shown as `__Response` in pretty output and retained in structured
reports. Kingfisher reuses evidence from the existing validation operation; it does
not execute `analyze`, perform additional identity lookups, or infer permissions.
Use `--redact` to hide validation responses, including these identity summaries.
An example of a small rule-authored response:

```json
{"result":"valid","metadata":{"id":"fixture-user"}}
```

Some built-in validators add allowlisted identity fields after successful validation.
Explicit rule-authored metadata takes precedence. Custom rules do not gain a provider
identity mapping from the rule ID: select the fields to report in `metadata` yourself.
Do not copy whole provider responses or include tokens, authentication objects, or
private `analysis` data in that map. Treat identity-bearing reports as sensitive.

## Using rules from the SDKs

The CLI and Rust, Python, and Node SDKs share rule loading, capture selection,
entropy checks, `pattern_requirements`, and Liquid filters. Requirements
run during detection for raw and decoded Base64 matches, before component resolution,
redaction, or live validation. A parsed requirement is enforced, not just inspection metadata.

| Rule behavior | Rust, Python and Node SDKs |
| --- | --- |
| YAML/TOML loading, confidence, path restrictions and Betterleaks expressions | Shared rule loader and compiled database; supply the logical path for path-aware scans |
| Character minimums, custom special characters, ignored substrings and checksums | Enforced by default, including named-capture checksum context and missing-capture policy |
| Required/optional components and `within` | Python and Node retain full-match context automatically. Rust callers needing exact full-match windows use `Scanner::scan_blob_with_context` and `Validator::with_scan_context`; existing vector-only methods retain their historical location-based association |
| `verify_candidates: true` | Shared fixed-origin eligibility, ranking, 16-combination budget, deadline and four-search concurrency limit; only explicit validation sends requests |
| Validation types, HTTP/gRPC matchers, OAuth2, Liquid/Expr signing and encryption | Shared validation engine; enable Rust's `validation` feature and call `Validator` explicitly |
| HTTP/AWS/GCP and multi-step revocation | Shared revocation engine; Python requires `confirm=True`, Node requires `confirm: true` |
| `visible: false` | Helpers remain in SDK results for association; filter `finding.visible` only when reporting |
| Examples, negative examples and references | Rule metadata for inspection/checking; examples are not scan-time allowlists |

Within one SDK validation batch, identical rules and resolved inputs share
completed results, including inconclusive outcomes. A deadline failure can be
retried once if another occurrence has more time remaining. Cancellation leaves
no partial cache entry. Different component values and separate batches are
checked independently.

SDK detection stays offline. CLI report switches, configuration files,
source enumeration, endpoint/TLS overrides and rate limits are application policy;
configure embedding APIs explicitly as described in the [Rust guide](../reference/library.md),
[Python guide](../reference/python-bindings.md), and [Node SDK guide](../reference/javascript-bindings.md).

## Rule schema

A Kingfisher YAML file contains a top-level `rules:` list. Each rule requires
`id`, `name`, and `pattern`. See the [complete detection example](#write-and-test-a-detection-rule).

| Field | Purpose and default |
| --- | --- |
| `id`, `name` | Stable unique ID for selectors and reports; human-readable name. |
| `pattern`, `path` | Content regex; optional source-path regex. An explicit path-only YAML rule uses `betterleaks_path_only: true` and still requires a `pattern` field. |
| `confidence`, `min_entropy` | Configured confidence (`medium` by default); minimum Shannon entropy of the selected secret (`0` by default). |
| `specificity`, `keywords` | Overlap priority (`0` by default); optional case-insensitive keyword prefilter. |
| `examples`, `negative_examples` | Synthetic strings that must match or be rejected after content filtering. |
| `tags`, `references` | Metadata labels and links to the credential format or provider contract. |
| `visible`, `depends_on_rule` | Findings are visible by default. Set `visible: false` on helper rules and associate them via [dependencies](#components-and-dependencies). |
| `pattern_requirements` | [Character and substring filters](#character-requirements) and [offline checksums](#checksum-intelligence). |
| `validation`, `authoritative` | Optional validator. `authoritative: false` keeps detection but skips its live check. |
| `allow_internal_ips`, `fallbacks`, `tls_mode` | [Internal-IP request](#internal-ip-validation), [HTTP alternatives](#ordered-http-fallback-endpoints), or per-rule [TLS policy](../usage/basic-scanning.md#tls-certificate-validation). |
| `revocation` | Optional, explicit action: `Http`, `HttpMultiStep`, `Betterleaks`, `AWS`, or `GCP`. |

`keywords` gate candidates on the raw or decoded source fragment before content filtering.
For a Base64-decoded match, keywords must occur in that decoded fragment; an empty keyword
list imposes no gate. Tags and references do not affect matching.

## Validation Types

Kingfisher supports these validation types:

1. `Assumed`: marks a high-signal match as `Assumed Valid (Not Live-Validated)` without a request. It is included by the `actionable` filter, not by the strict `active` filter.
2. `Http` and `Grpc`: YAML-native validation flows. Prefer these first.
3. [`Betterleaks`](#betterleaks-validation-in-kingfisher-yaml): Expr programs for validation and optional credential analysis.
4. Typed validators: `AWS`, `AzureStorage`, `Coinbase`, `CredentialUri`, `Ethereum`, `GCP`, `MongoDB`, `MySQL`, `Postgres`, `Jdbc`, and `JWT`. `CredentialUri` dispatches a named `URI` capture (falling back to `TOKEN`) to HTTPS Basic Auth, SMTP AUTH, or a supported database validator. Unsupported schemes are not verified. `Ethereum` checks key material offline and does not establish live activity.
5. `Raw`: an existing Rust-backed validator selected by its `content` name, such as `validation: { type: Raw, content: smtp }`. An unknown name is unverified.

Prefer YAML `Http` or `Grpc` for new requests. Use an existing typed family when it fits.
Reserve new Rust validators for checks the rule format cannot express reliably.

Before enabling live validation, review where each rule sends candidates. Some built-in
validators use fixed vendor-hosted endpoints, even when you scan self-hosted configurations.
For custom rules, use a read-only endpoint and a fixed HTTPS origin from trusted configuration,
not one chosen by a finding. Use `--no-validate` for detection-only scans or `--exclude-rule`
to omit a particular rule.

### Internal IP validation

Add `allow_internal_ips: true` alongside `validation` in a trusted custom Kingfisher YAML rule to
declare that it needs access to internal IPs. Pass `--enable-rule-internal-ips` on the CLI to honor
the declaration. The rule defaults to `false` when the field is omitted.

Existing YAML and Betterleaks TOML rules work without edits. Use `--enable-internal-ips-for` to
allow a rule from either format by ID, including a YAML rule that omits the field or sets it to
`false`. See [the CLI examples](../usage/basic-scanning.md#allow-internal-ips-for-selected-rules).

### Overlapping rules and validation deduplication

When matches from different rules occur on the same line, a higher `specificity` can
suppress a lower-priority finding whose selected value is a substring of its value.
Equal specificity preserves both. Surviving rules validate independently; Kingfisher
does not select a provider based on the token alone.

Repeated occurrences with the same rule and resolved validation inputs are grouped for
validation. Different component values can require separate checks. `--no-dedup` controls
reported occurrences, not validation grouping.

Rules without a `validation` block produce `Not Attempted` findings. They are not treated as
active, inactive, or skipped because no validation result was produced.

### HTTP requests and response matchers

An `Http` validator has one `validation.content.request` with `method` and `url`.
Use Liquid in the URL, header values, and optional `body` or `multipart` parts. A
multipart part has `name`, `type` (`text` or `file`), `content`, and optional
`content_type`. `file` uses rendered inline bytes, not a path on the scanner host.

Set `response_matcher` on the request. All configured checks must pass. HTTP and
gRPC validation require a non-empty `StatusMatch`, `WordMatch`, or `HeaderMatch`;
`JsonValid` or `XmlValid` alone is not evidence of authentication.

| Matcher | Fields and behavior |
| --- | --- |
| `StatusMatch` | `status`: list of HTTP status codes. Any may match; leave `match_all_status` off for alternatives. `negative: true` inverts the check. |
| `WordMatch` | `words`: case-sensitive substrings. Match any by default, or all with `match_all_words: true`. `negative: true` inverts the check. It does not parse JSON fields. |
| `HeaderMatch` | `header` and `expected`: case-insensitive substrings of the first header value. Match any by default, or all with `match_all_values: true`. |
| `JsonValid`, `XmlValid` | Check parseability, not the meaning of the response. |

Require a provider-specific success signal. An HTTP `200` or a parseable body alone
can be an unauthenticated response. For structural JSON checks and provider-specific
rejection codes, use a [Betterleaks expression](#betterleaks-validation-in-kingfisher-yaml).
With `Http`, an unmatched `401` is treated as inactive; other mismatches are not proof
of inactivity. Leave `response_is_html` off unless the verifier intentionally returns HTML.
The legacy `report_response` entry is not a matcher or a redaction control; use `--redact`
on scans when sharing output. Assume response bodies can contain sensitive data.

### Ordered HTTP fallback endpoints

**Primary only is the default. Existing Kingfisher YAML and Betterleaks TOML rules
need no edits.** Keep the existing `validation:` and `revocation:` definitions as
the primary configuration. Add an optional rule-level `fallbacks:` list only when
you want additional HTTP environments.

Fallback environments require `--fallbacks` on the CLI, `.http_fallbacks(true)`
on Rust's `ValidatorBuilder`/`ValidationEngine`, `Validator(http_fallbacks=True)`
in Python, or `new Validator({ httpFallbacks: true })` in Node. Without opt-in,
fallback templates are not rendered, their hosts are
not resolved or contacted, and fallback-only variables are not required. Existing
explicit `--endpoint` and template-variable overrides still determine the primary.
The flag does **not** enable automatic revocation: `scan` and `validate` never
revoke credentials. Revocation remains a separate, explicitly invoked operation.

Each fallback has a unique `id` and chooses **one** of these forms:

**Reuse the primary logic, not the primary destination.** These options copy the
request/action settings so they need not be duplicated. You still provide the
fallback target in `url`, `revocation_url`, or `revocation_urls`; the primary URL(s)
are never inherited. For example, both environments can use the same Bearer header
and response matchers while contacting different service instances.

| `reuse_primary_validation_logic` | Required fields | Meaning |
| --- | --- | --- |
| `true` | Fallback-level `url:` | Copy the primary HTTP validation, replacing only `request.url`. Keep its method, headers, body, matchers, multipart and authentication. A separate `validation:` is forbidden. |
| `false` or omitted | Complete `validation: { type: Http, content: ... }` | Independent HTTP validation. Nothing is merged with the primary. A fallback-level `url:` is forbidden. |

Incomplete or mixed forms are configuration errors, not implicit inheritance.

Revocation has an **independent** choice, also defaulting to false:

| `reuse_primary_revocation_logic` | Configuration | Meaning |
| --- | --- | --- |
| `true`, primary `Http` | Required `revocation_url:` | Copy the complete primary action, replacing only its request URL. |
| `true`, primary `HttpMultiStep` | Required `revocation_urls:` | Copy the complete primary program, replacing each step URL in order. Exactly one nonblank URL per step (one or two steps). |
| `false` or omitted | Optional complete `revocation:` | Independent action; if omitted, revocation is unavailable for this fallback. |

Primary revocation must exist and be HTTP or HTTP multi-step when reuse is true.
Do not combine reuse with a separate `revocation:` definition. URL overrides are
forbidden when reuse is false. `revocation_url` is for a single request only;
`revocation_urls` is for multi-step only. Headers, methods, bodies, response
matchers and extractors are preserved without merging or other overrides.
Both switches default to false.

There may be **at most two fallbacks** (three environments including primary).
This safety cap is not relaxed by `--no-limits`.
IDs use ASCII letters, digits, `_`, `-`, or `.`; `primary` is reserved. Nested
fallbacks, references to other fallbacks, and non-HTTP fallback validators are not
supported.

Save this complete example as `service.yml`. The fictional API returns the literal
marker `"authenticated":true` only for an authenticated request, and `204` only
after successful deletion. The second fallback uses independent validation and
does not support revocation.

```yaml
rules:
  - id: custom.example.token
    name: Example service token
    pattern: '\b(svc_[A-Za-z0-9]{32})\b'
    examples:
      - 'svc_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6'
    negative_examples:
      - 'svc_short'
    validation:
      type: Http
      content:
        request:
          method: GET
          url: https://primary.example.invalid/v1/me
          headers:
            Authorization: "Bearer {{ TOKEN }}"
          response_matcher:
            - type: StatusMatch
              status: [200]
            - type: JsonValid
            - type: WordMatch
              words: ['"authenticated":true']
    revocation:
      type: Http
      content:
        request:
          method: DELETE
          url: https://primary.example.invalid/v1/tokens/self
          headers:
            Authorization: "Bearer {{ TOKEN }}"
          response_matcher:
            - type: StatusMatch
              status: [204]
    fallbacks:
      - id: secondary
        reuse_primary_validation_logic: true  # Reuse GET, headers and response matchers.
        url: https://secondary.example.invalid/v1/me
        reuse_primary_revocation_logic: true  # Reuse DELETE, headers and response matchers.
        revocation_url: https://secondary.example.invalid/v1/tokens/self
      - id: legacy-service
        # reuse_primary_validation_logic defaults to false.
        validation:
          type: Http
          content:
            request:
              method: POST
              url: https://legacy.example.invalid/check
              headers:
                X-API-Key: "{{ TOKEN }}"
              response_matcher:
                - type: StatusMatch
                  status: [200]
                - type: WordMatch
                  words: ['"authenticated":true']
```

Check loading and detection with `rules check`, as in the
[detection example](#write-and-test-a-detection-rule). The `.invalid` endpoints
do not exist. To exercise selection, point a copy of the rule at trusted mock
endpoints you control and put the synthetic token in `fixture-token.txt`:

```bash
kingfisher validate --rules-path ./service-mock.yml --no-builtins \
  --rule custom.example.token --fallbacks --format toon --no-update-check \
  - < ./fixture-token.txt
```

For a loopback mock, grant access with `--enable-internal-ips-for custom.example.token`.
Omit `--fallbacks` to verify primary-only behavior.

Validation always starts at primary, then tries enabled fallbacks in declaration
order and stops at the first matcher-confirmed success. Alternatives do not add
detection rules or duplicate a finding. Each endpoint uses the configured retries
and response-size limit within one overall deadline; a slow endpoint can consume
the remaining budget. If none succeeds, any inconclusive attempt keeps the final
outcome inconclusive. Inactive means every **enabled** endpoint rejected it; without
opt-in this means only the primary, not every possible environment.
An enabled fallback with missing inputs also keeps the result inconclusive, with
credential-free diagnostics naming the missing variables. For `validate`, `--arg`
continues to map only to primary validation variables; use named `--var` inputs
for fallback-only fields.

Successful HTTP validation privately retains `VALIDATION_URL`, `VALIDATION_ORIGIN`,
`VALIDATION_ENDPOINT_INDEX` (zero-based), and the enabled `VALIDATION_ENDPOINT_COUNT`.
A named fallback also retains `VALIDATION_FALLBACK_ID`. Result-based revocation uses
only that environment's resolved action: an independent `revocation:` or explicit
primary revocation reuse with replacement URL(s). If neither is configured,
revocation is unavailable. Reuse of validation does **not** imply reuse of revocation.
Selected fallback actions and legacy revocation URL lists must use the accepted
origin. Primary scalar actions retain their configured destination, even when
fallbacks are enabled; primary validation and revocation may use different origins.
A `revocation_urls` list maps existing steps; it is **not** a list of alternative
mutation targets. Validation may
try environments in order; revocation never falls back to another environment.
Redirects are disabled, and response extractors cannot overwrite selection variables.
If a crypto-templated fallback URL uses a prior response after a mutating step,
start it with a fixed origin matching validation or `{{ VALIDATION_ORIGIN }}`
followed by `/`, `?`, or `#`.
URLs may contain secrets; selection snapshots stay out of ordinary reports.

#### Validate, select, then revoke

`revoke --fallbacks` performs validation itself, retains the verified endpoint
internally, and executes only that environment's resolved action. No preceding
`validate` command or manual endpoint variables are needed:

```bash
kingfisher revoke --rules-path ./service-mock.yml --no-builtins \
  --rule custom.example.token --fallbacks --format toon --no-update-check \
  - < ./fixture-token.txt
```

The command requires one unambiguous rule with HTTP validation. It checks primary
first, then the configured alternatives, stopping at the first **verified-active**
result. If validation is inactive, inconclusive, skipped, unavailable, or times out,
no revocation action runs. If the first verified environment has no revocation
configured or lacks action inputs, the command also stops; it does not continue
searching for another environment to mutate. Validation retries are allowed, but
HTTP mutations are never automatically retried or moved to another environment.

Pass credential/supporting values using `--var NAME=VALUE`. With `--fallbacks`,
`--arg` maps alphabetically across validation and possible action inputs, excluding
internal endpoint state and values extracted by earlier revocation steps. Named
variables are recommended for compound credentials. `TOKEN` and `VALIDATION_*`
endpoint-selection variables are determined internally and cannot be overridden.
For private services, use one of the [internal-IP validation options](../usage/basic-scanning.md#allow-internal-ips-for-selected-rules).
The selection phase uses the same address checks and TLS policy as direct validation.

`--timeout` bounds the whole validation phase, including fallback attempts and
validation retries. Revocation retains its individual HTTP/AWS request/step timeouts.
`--retries` controls validation retries and read-only revocation lookup retries,
never mutation retries. A timeout after submission can mean the action occurred;
verify provider state before retrying manually.

Without `--fallbacks`, `revoke` retains legacy direct-primary behavior and does not
add validation requests. `scan` and `validate` never revoke automatically.

JSON/TOON output includes a safe `fallback_id` when validation or revocation selects
a named alternative; private endpoint URLs remain internal. Scan-generated fallback
revoke commands use the same validate-to-select workflow rather than forwarding
old `VALIDATION_*` values, so the environment is re-established when executed.
SDK result-based revocation instead reuses its exact retained validation snapshot
without revalidation or an additional execution-policy setting.

Legacy scalar `request.url` rules retain their behavior. Legacy `url: [...]` inputs
remain readable, but additional URLs require the same explicit execution opt-in
and are limited to two when enabled. Longer legacy lists still load and try the
primary and first two alternatives, with a warning that remaining URLs are ignored.
Do not mix those lists with named `fallbacks`.
Their legacy revocation URL lists select the corresponding validated index; missing
or mismatched selections fail before mutation. Use named profiles for new rules.

### OAuth2 authentication for HTTP verification services

Use `validation.content.auth.oauth2` when an internal verifier requires its own
access token. The resource-owner password grant authenticates the scanner to
that service; `{{ TOKEN }}` remains the candidate secret being checked. Use
this block only for a trusted verifier that requires the password grant.
Omitting it preserves the rule's existing request without a token exchange.

Add this `validation` block to a rule:

```yaml
validation:
  type: Http
  content:
    auth:
      oauth2:
        token_endpoint: https://idp.example.invalid/oauth2/token
        token_header: X-Proxy-Authorization # Optional; defaults to Authorization
        ropc:
          username_env: KF_VERIFIER_USERNAME
          password_env: KF_VERIFIER_PASSWORD
          client_id: kingfisher
          client_secret_env: KF_VERIFIER_CLIENT_SECRET # Optional
          scope: verify                              # Optional
    request:
      method: GET
      url: https://verifier.example.invalid/verify
      headers:
        Authorization: "Bearer {{ TOKEN }}"
      response_matcher:
        - type: StatusMatch
          status: [200]
        - type: WordMatch
          words: ['"valid":true']
```

The [complete example rule](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/fixtures/acme-oauth2.yml)
can be checked offline. For live use, replace the reserved endpoints and response
matchers with your service's contract, then set the named environment variables.

```bash
kingfisher rules check \
  --rules-path crates/kingfisher-scanner/examples/fixtures/acme-oauth2.yml \
  --load-builtins=false --warnings-as-errors --no-update-check
```

`username` and `password` may be configured directly instead of `username_env`
and `password_env`; choose exactly one form for each. `client_secret` and
`client_secret_env` are optional alternatives. Prefer environment references over
stored literal credentials. CLI JSON inspection, Python `Rules.detail()` and Node `rules.detail()` redact
literal OAuth2 `username`, `password` and `client_secret` values as `[REDACTED]`,
while retaining environment references. Direct Rust configuration serialization
remains lossless and can expose literals; treat it as sensitive. Credentials are
form encoded in the token request; a client secret, when supplied, is sent as
`client_secret` in that form.

Tokens are shared across concurrent checks within one validation session and
reused until shortly before `expires_in`. Without an expiry, they are refreshed
after 54 seconds (a 60-second lifetime with an early-refresh margin). Failed
exchanges use exponential cooldowns from 1 to 64 seconds, including after
cancellation. Token responses are capped at 64 KiB. Authentication failures are
inconclusive validation results, never proof that the candidate secret is invalid.

Both endpoints use HTTPS with strict certificate verification, even with
`--ignore-certs` or Rust's `ValidationEngine::use_lax_tls` option. OAuth2 uses separate
transports so those options and custom validator HTTP clients cannot weaken
protection of the scanner's password-grant credentials or service access token.
HTTPS requests honor environment proxy and `NO_PROXY` settings. The default DNS
policy also checks proxy hostnames, so a proxy hostname that resolves to a private
address can block requests to public endpoints. Use a trusted certificate for
internal services. The only plain-HTTP exception is loopback with an
[internal-IP validation opt-in](../usage/basic-scanning.md#allow-internal-ips-for-selected-rules) for local development.
In Rust, use `allow_internal_ips(true)`.
Those loopback HTTP token and verifier requests connect directly, bypassing all
proxies so plaintext credentials cannot be sent through an ambient proxy.
This exception does not disable proxies for HTTPS or other validator traffic.
Verifier origins and token endpoints must be literal operator configuration;
finding templates cannot choose their hosts. Redirects are disabled for both
exchanges, and the access token is sent only to the configured verifier origin.
Internal HTTPS services also require the internal-IP opt-in. Token responses are
never reported, and access tokens echoed by a verifier are redacted.

The token header must not collide with a configured request header, standard
`User-Agent`/`Accept` headers, or reserved transport headers. Use
`X-Proxy-Authorization` when the candidate already occupies `Authorization`.
This auth block is supported for HTTP validation, not revocation.

### SMTP authentication

SMTP checks authenticate without sending a message. `CredentialUri` supports
`smtp://user:password@host:587` and `smtps://user:password@host:465`. Percent-encode
reserved characters in URI usernames and passwords.

For separate environment variables or configuration fields, load the
[custom SMTP rule example](https://github.com/mongodb/kingfisher/blob/main/examples/rules/smtp.yml):

```sh
kingfisher scan ./fixture.env --rules-path examples/rules/smtp.yml \
  --load-builtins=false --no-validate --format toon --no-update-check
```

The example associates `SMTP_PASSWORD` with nearby `SMTP_HOST`, `SMTP_USERNAME`, and
optional `SMTP_PORT` fields using invisible helper rules. It also accepts lowercase
configuration keys and `:` assignments. Customize its `custom.smtp` namespace,
patterns, and eight-line dependency windows for your organization. Missing required
fields within the window suppress the password finding; distinct competing hosts,
usernames, or ports skip validation instead of guessing a credential pair. Separate
fields are currently supported through custom rules, rather than a built-in detector.

The Raw input contract is `validation: {type: Raw, content: smtp}` with the password
in `TOKEN`, the host in `SMTP_HOST`, the username in `SMTP_USERNAME`, and an optional
`SMTP_PORT`. Hosts must be bare hostnames/IPs; bracket IPv6 addresses. An explicit
port selects one endpoint, using implicit TLS on port 465 and mandatory STARTTLS
on other ports. `smtps` URIs use implicit TLS on any explicit port and default to
465. Without a port, `smtp` URIs and separate fields try 587 with STARTTLS, 465 with
implicit TLS, then 25 with STARTTLS. Each fallback probe has a three-second budget;
an explicit port has a ten-second budget. The overall validation timeout also
applies. Probing stops after the first definitive authentication result.

Only advertised AUTH PLAIN or LOGIN mechanisms are used, after TLS succeeds.
SMTP 235 means active; SMTP 535 means rejected credentials. Connection failures,
TLS errors, timeouts, unsupported mechanisms, and other replies are inconclusive.
Server reply text is omitted from reports. Internal targets require an
[internal-IP validation opt-in](../usage/basic-scanning.md#allow-internal-ips-for-selected-rules), and TLS follows the
existing validation TLS policy.
SMTP provides no portable credential-revocation operation.

### gRPC validation

`Grpc` performs a unary request over HTTP/2. Supply an HTTPS URL with the full
`/package.Service/Method` path. The body is the framed request, not JSON or an
unframed protobuf message. This `validation` block sends an empty protobuf message
to a fictional identity service:

```yaml
validation:
  type: Grpc
  content:
    request:
      url: https://grpc.example.invalid/acme.identity.v1.Identity/GetCaller
      headers:
        content-type: application/grpc
        te: trailers
        authorization: 'Bearer {{ TOKEN }}'
      body: "\u0000\u0000\u0000\u0000\u0000"
      response_matcher:
        - type: StatusMatch
          status: [200]
```

Kingfisher requires exact `grpc-status: 0` as well as passing matchers. Status
matchers see the HTTP status, header matchers see merged headers and trailers,
and body matchers see the `grpc-status=...` summary rather than decoded protobuf.
`grpc-status: 16` is treated as inactive; other nonzero or missing gRPC statuses
are inconclusive. Choose a method that requires authentication and has no side effects.

## Revocation

Add `revocation` only when the service supports a narrowly scoped action for
the specific credential. Use `Http` for a single request, `HttpMultiStep`
for a lookup followed by a mutation, or an existing `AWS`, `GCP`, or
`Betterleaks` action where applicable. Scanning and validation do not revoke
secrets. See the [provider contracts and required inputs](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/revocation-sources.md)
for the built-in bindings.

The success matcher should confirm completion. A response that merely accepts
an asynchronous operation is not proof that the key is revoked. For a lookup,
require an exact mapping from the full credential to its ID. Masked prefixes
and display names can identify multiple targets.

Before running `revoke`, [check the selector](../features/revocation.md) with
`rules list`. A rule ID can also select IDs that extend it with a dot or hyphen.
A primary-only command can attempt more than one matching action.

### Multi-step revocation

`HttpMultiStep` accepts one or two requests. The final step requires a non-empty
`response_matcher` and is never retried automatically. An earlier lookup passes
extracted values to later Liquid templates under uppercase variable names.
Missing or failed extraction stops the action. Matchers only determine success
for the final step; do not rely on an intermediate `response_matcher` to guard
the mutation. Use a lookup contract whose success-only field identifies the
authenticated credential, or a `Betterleaks` revocation expression if you need
to branch explicitly on the lookup status.

| Extractor `type` | Fields and result |
| --- | --- |
| `JsonPath` | `path`: simple object fields and array indexes, e.g. `$.data.id` or `$.items[0].id`. |
| `Regex` | `pattern`: first capture group of a response-body match. |
| `Header` | `name`: response header value. |
| `Body` | Entire response body. |
| `StatusCode` | HTTP status code as a string. |

This complete example assumes a fictional lookup that returns
`{"current":{"id":"fixture-key"}}` only for the authenticated credential. The
deletion uses the extracted ID as a path segment at the same fixed origin.

```yaml
rules:
  - name: Example deployment token
    id: acme.deployment-token
    pattern: '\b(acme_dep_[A-Za-z0-9]{24})\b'
    examples:
      - 'acme_dep_Q7j3Wp9vNx2sLd5cRt8mKe4Y'
    negative_examples:
      - 'acme_dep_short'
    revocation:
      type: HttpMultiStep
      content:
        steps:
          - name: lookup_token_id
            request:
              method: GET
              url: https://deploy.example.invalid/v1/tokens/current
              headers:
                Authorization: 'Bearer {{ TOKEN }}'
            extract:
              TOKEN_ID:
                type: JsonPath
                path: '$.current.id'
          - name: delete_token
            request:
              method: DELETE
              url: 'https://deploy.example.invalid/v1/tokens/{{ TOKEN_ID | url_encode }}'
              headers:
                Authorization: 'Bearer {{ TOKEN }}'
              response_matcher:
                - type: StatusMatch
                  status: [204]
```

This example has no validator, so use direct revocation against a controlled mock
to test it. To use this action with [named fallbacks](#ordered-http-fallback-endpoints),
define primary HTTP validation and provide one `revocation_urls` replacement per
step when reusing the action. Never let a response select the destination origin.

## Cryptographic authentication

Custom rules can perform ECDH, ECDSA, authenticated encryption and key derivation
without a native provider validator ([#587](https://github.com/mongodb/kingfisher/issues/587)).
The shared implementation lives in `kingfisher-rules`; the Betterleaks expression
runtime lives in `kingfisher-scanner`. The CLI and Rust/Python/Node SDK validators
use these same rule capabilities, not separate SDK cryptography APIs. Existing
YAML/TOML rules and legacy filters keep working without edits. These additions
are **Kingfisher extensions**: a Betterleaks expression or TOML rule using them
is not necessarily portable to upstream Betterleaks.

### Key formats and limits

Lengths below are **decoded bytes**, not Base64 character counts. Curve and
signature-format names are literal, case-sensitive strings.

| Operation | Accepted material / contract |
| --- | --- |
| `P-256` | Private: raw 32-byte big-endian scalar; public: 65-byte uncompressed SEC1 (`04 \|\| x \|\| y`). ECDH returns 32 bytes. ECDSA hashes the message with SHA-256. |
| `P-384` | Private: raw 48-byte big-endian scalar; public: 97-byte uncompressed SEC1. ECDH returns 48 bytes. ECDSA hashes the message with SHA-384. |
| EC containers | P-256/P-384 also accept unencrypted RFC 5915 `EC PRIVATE KEY` or PKCS#8 `PRIVATE KEY` PEM for private arguments, and SPKI `PUBLIC KEY` PEM for public arguments. The first matching PEM block is used. The curve must match. |
| `X25519` | ECDH/public-key derivation only: raw private and public keys are 32 bytes; shared secret is 32 bytes. Not an ECDSA curve. |
| ECDSA signatures | `p1363` (default): fixed-width `r \|\| s`, 64 bytes for P-256 or 96 for P-384. `der`: ASN.1 DER signature. Pass the **message**, not a precomputed digest. |
| AES-GCM | AES-128 or AES-256 key (16 or 32 bytes), 12-byte nonce, arbitrary plaintext/AAD. Sealed output is `ciphertext \|\| tag` with a 16-byte tag. No unauthenticated plaintext is returned on failure. |
| HKDF-SHA256 | Input key material, salt and info are bytes; output length **1–8160** bytes. Use protocol-specific info/domain separation. |
| PBKDF2-HMAC-SHA256 | Password and salt are bytes; iterations **1–1,000,000**, output **1–65,536** bytes, and total work `iterations * ceil(length / 32) <= 4,000,000`. |
| Cumulative budget | Each expression program and each Liquid request attempt shares one work budget across the new cryptographic calls, including those repeated by `map`/`filter` or `{% for %}`. URL, headers, body, and multipart fields share the budget, as do response extractors within each revocation step. The budget allows one maximal small-input PBKDF2 derivation plus roughly 1,000 inexpensive operations. Elliptic-curve operations count more, especially P-384. Each HTTP validation retry has a fresh budget. A read-only revocation retry resends the rendered request. Input sizes also count; PBKDF2 salt and HKDF info are charged for every 32-byte output block. Valid iteration/output lengths can therefore still exceed the budget. Both rule formats report exhausted budgets as unavailable with reason `invalid_configuration`. |
| Scan-time templates | Pattern-requirement checksums support `sha384`, `sha512` and `hmac_sha512` alongside legacy helpers such as `sha256`. Key agreement, signing, encryption, key derivation and random-byte filters are reserved for validation and revocation. Invalid checksum template syntax produces a warning when the rule loads. Candidates that require the invalid template fail the checksum. |
| Ed25519 | Raw 32-byte private **seed**, 32-byte public key, 64-byte signature; not a 64-byte expanded private key or Ed25519ph. |
| Randomness | OS-backed cryptographic random bytes; requested length **1–65,536**. |

### Liquid binary filters

Every binary input and binary output in this table uses **standard padded
Base64**, including messages, keys, signatures, AAD and KDF salt/info. EC key
arguments (`ecdh`, `ec_public_key`, `ecdsa_sign`, `ecdsa_verify`) also accept PEM
text directly, so a captured PEM `TOKEN` needs no `b64enc`; Base64 of the PEM
still works.
An empty byte string is `''`. Curve/format strings and integer arguments are
**not** encoded. Verification/equality return booleans. Do not pipe arbitrary
binary data through the legacy text-oriented `b64dec`/`b64url_dec`: their UTF-8
conversion can lose bytes. Chain the encoded output directly into the next binary
filter. Use `b64enc` only to introduce UTF-8 text into that chain.

In the signatures below, `*_b64` denotes Base64-encoded bytes; brackets indicate
an optional argument and are not Liquid syntax.

| Liquid pipeline | Result |
| --- | --- |
| `public_b64 \| ecdh: private_b64, curve` | Shared secret, Base64; apply HKDF before using as an encryption key. |
| `private_b64 \| ec_public_key: curve` | Public key, Base64 (uncompressed SEC1 for P-curves; raw X25519). |
| `message_b64 \| ecdsa_sign: private_b64, curve [, format]` | Signature, Base64; format defaults to `p1363`. |
| `message_b64 \| ecdsa_verify: public_b64, signature_b64, curve [, format]` | Boolean signature check. |
| `plaintext_b64 \| aes_gcm_encrypt: key_b64, nonce_b64 [, aad_b64]` | Sealed ciphertext/tag, Base64; omitted AAD is empty. |
| `sealed_b64 \| aes_gcm_decrypt: key_b64, nonce_b64 [, aad_b64]` | Authenticated plaintext, Base64; omitted AAD is empty. |
| `ikm_b64 \| hkdf_sha256: salt_b64, info_b64, length` | Derived bytes, Base64. |
| `password_b64 \| pbkdf2_sha256: salt_b64, iterations, length` | Derived bytes, Base64. |
| `seed_b64 \| ed25519_public_key` | Raw public key, Base64. |
| `message_b64 \| ed25519_sign: seed_b64` | Signature, Base64. |
| `message_b64 \| ed25519_verify: public_b64, signature_b64` | Boolean signature check. |
| `'' \| random_bytes: length` | Random bytes, Base64; pipeline input is ignored. |
| `a_b64 \| constant_time_eq: b_b64` | Boolean comparison of decoded bytes, not their encoded spelling. |

Text hashing/HMAC follows the existing text-filter convention instead:
`text | sha384` and `text | sha512` return lowercase hex, like `sha256`;
`text | hmac_sha512: key_text` returns standard Base64, like `hmac_sha384`.
The HMAC input and key are literal UTF-8 text, **not** Base64-decoded keys. For
arbitrary binary HMAC inputs, use the expression functions below.

For example, this one template preserves binary data through ECDH → HKDF → AES:

```liquid
{%- assign shared_b64 = PINNED_PEER_PUBLIC_B64 | ecdh: EPHEMERAL_PRIVATE_B64, 'X25519' -%}
{%- assign salt_b64 = '' | random_bytes: 16 -%}
{%- assign info_b64 = 'provider/identity/v1' | b64enc -%}
{%- assign key_b64 = shared_b64 | hkdf_sha256: salt_b64, info_b64, 32 -%}
{%- assign nonce_b64 = '' | random_bytes: 12 -%}
{%- assign message_b64 = '{"operation":"identity"}' | b64enc -%}
{{- message_b64 | aes_gcm_encrypt: key_b64, nonce_b64 -}}
```

### Betterleaks expression functions

Expression helpers consume and return **raw bytes**, unless noted. `bytes(text)`
introduces UTF-8 bytes; `hex.decode(text)`, `base64.decode(text)` and
`base64url.decode(text)` decode wire encodings without a lossy string conversion.
The decoders also accept bytes that hold UTF-8 encoded text.
Use `hex.encode(raw)`, `base64.encode(raw)` or `base64url.encode(raw)` for output
(standard padded Base64 or unpadded URL-safe Base64 respectively). Do not convert
keys, shared secrets or decrypted binary data with `string(raw)`.

| Expression call | Result |
| --- | --- |
| `crypto.ecPublicKey(curve, private)` | Public-key bytes. |
| `crypto.ecdh(curve, private, peerPublic)` | Shared-secret bytes. |
| `crypto.ecdsaSign(curve, private, message [, format])` | Signature bytes; default `p1363`. |
| `crypto.ecdsaVerify(curve, public, message, signature [, format])` | Boolean signature check. |
| `crypto.aesGcmEncrypt(key, nonce, plaintext [, aad])` | Sealed ciphertext/tag bytes; default AAD is empty bytes. |
| `crypto.aesGcmDecrypt(key, nonce, sealed [, aad])` | Authenticated plaintext bytes; default AAD is empty bytes. |
| `crypto.hkdfSha256(ikm, salt, info, length)` | Derived bytes. |
| `crypto.pbkdf2Sha256(password, salt, iterations, length)` | Derived bytes. |
| `crypto.ed25519PublicKey(seed)` | Public-key bytes. |
| `crypto.ed25519Sign(seed, message)` | Signature bytes. |
| `crypto.ed25519Verify(public, message, signature)` | Boolean signature check. |
| `crypto.randomBytes(length)` | Random bytes. |
| `crypto.constantTimeEqual(a, b)` | Boolean comparison of bytes. |
| `crypto.sha384(message)`, `crypto.sha512(message)` | Lowercase **hex strings**, matching legacy `crypto.sha256`, not raw digests. |
| `crypto.hmacSha384(key, message)`, `crypto.hmacSha512(key, message)` | Raw HMAC bytes; the **key comes first**. |

### Complete advanced rules

Load the [complete cryptographic-authentication scaffold](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/rules/cryptographic-auth.yml)
for two equivalent rules: a Liquid `Http` validator and a YAML `Betterleaks`
expression program. Both associate a nearby, invisible client-ID component,
generate an independent ephemeral X25519 exchange key, derive an AES-256 key with
HKDF, encrypt a read-only identity request, and sign the full envelope with the
candidate P-256 key. The file specifies the canonical AAD/signing bytes and
response contract. Its published RFC test keys are **nonproduction**; even the
illustrative peer pin has a publicly known private counterpart.

```bash
kingfisher rules check \
  --rules-path crates/kingfisher-scanner/examples/rules/cryptographic-auth.yml \
  --load-builtins=false \
  --no-update-check
```

This check is offline: it validates loading/detection examples, not a real
provider or successful live authentication. The literal
`https://crypto.example.invalid/v1/verify` endpoint is deliberately nonfunctional.
Before live use, replace the fixed origin, trusted peer pin, wire format and
success contract with the provider's reviewed protocol; do not capture hosts or
peer keys from untrusted source. The example has **no revocation action**.

Liquid assignments are local to a template: generating a nonce in a header does
not make it available to the body. Keep coupled values in one template, as in the
scaffold. Crypto templates are parsed but not rendered during offline input
preparation, so preparation does not generate randomness or repeat expensive
operations. Only unambiguous external requirements are diagnosed there; execution
still checks inputs in the branches actually taken. `Http` validation remains a
single request; `HttpMultiStep` is a revocation type, not a new validation schema.
Expression programs can use existing HTTP calls when a reviewed protocol requires
a challenge before its proof.

**A header applying a new cryptographic filter aborts the request on parsing,
rendering, or HTTP header-conversion failure**, and validation is reported as
unavailable rather than inactive. A filter name in plain text, a string literal,
or a Liquid comment/raw block does not enable this policy. Legacy HTTP header
errors (including existing hash/HMAC filters) still omit that header without
aborting, preserving rules from 2.19.1 and earlier. Require the provider to reject
missing authentication, and never accept an unauthenticated landing page as proof.

### Cryptographic validation safety

- Pin the peer key and HTTPS origin in trusted configuration; keep TLS verification
  enabled. Never let a finding select where credentials or proofs are sent.
- Feed raw ECDH output through HKDF with the provider's salt/info. Keep exchange
  keys separate from signing keys unless the protocol explicitly requires reuse.
- Never reuse an AES-GCM nonce with the same key. Generate fresh ephemeral keys,
  salt and nonces per request; random nonces still require collision/volume limits
  for long-lived keys. Authenticate protocol context with AAD and enforce replay
  protection according to the provider's protocol.
- A local signature check, successful decryption, HTTP 200 or parseable JSON alone
  does **not** prove a credential is active. Require the provider's authoritative
  current-status signal and bind it to the expected identity/request. Liquid
  `WordMatch` is a substring check, not a structural JSON assertion: the scaffold
  assumes its exact canonical success-body contract; prefer expression JSON field
  checks for more complex responses.
- Keep KDF costs within the bounds above, and choose reviewed fixed costs instead
  of accepting attacker-selected iterations or output sizes.
- Malformed keys/encodings, unsupported curves/formats and authentication failures
  must fail closed, never become valid results or partial plaintext. Do not catch
  cryptographic errors and continue with an empty/default secret.
- The shared primitives and Kingfisher validation diagnostics omit cryptographic
  inputs. **Applications rendering raw Liquid templates must not log or return full
  engine errors**: Liquid may attach runtime inputs or source expressions outside
  the filter itself. Map parser/render failures to a static, safe error instead.
  Avoid logging keys, shared secrets, plaintext, raw provider bodies or detailed
  failure causes; do not expose a decryption/signature oracle.
- Keep validation read-only. Add revocation only for an explicitly supported,
  narrowly scoped provider action with reliable success semantics and separate
  operator authorization; these helpers do not enable revocation automatically.

## Templating with Liquid

`{{ TOKEN }}` is the selected secret. Scan-time named captures are available as
uppercase variables, and associated components use the names in `depends_on_rule`.
In direct commands, supply supporting inputs explicitly with `--var NAME=VALUE`.
Use `-` to read the main secret from standard input instead of a command-line argument.
Do not put live credentials in rule files or example commands.

Use `|` to chain filters and `:` to pass arguments. Keep secret templates out of a
request URL when the service accepts authentication in a header.

```liquid
Authorization: Basic {{ "fixture-user:" | append: TOKEN | b64enc }}
```

### Built-in & Custom Liquid Filters

Common filters are listed below; ECDH, ECDSA, AES-GCM, KDF, Ed25519 and binary
randomness/comparison filters are covered in the [cryptographic reference](#cryptographic-authentication).

| Filter                | Parameters                                   | Description                                                                                                    | Example                                                             |
| --------------------- | -------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `b64enc`              | –                                            | Base64-encodes the input using the standard alphabet.                                                          | `{{ TOKEN \| b64enc }}`                                              |
| `b64url_enc`          | –                                            | URL-safe Base64 (no padding). Useful for JWT headers & payloads.                                               | `{{ TOKEN \| b64url_enc }}`                                          |
| `b64dec`              | –                                            | Decodes a Base64 string.                                                                                        | `{{ "aGVsbG8=" \| b64dec }}`                                         |
| `b64url_dec`          | –                                            | Decodes a URL-safe Base64 string (with or without padding).                                                     | `{{ "Kys_Pw" \| b64url_dec }}`                                       |
| `sha256`              | –                                            | Computes the SHA-256 hex digest of the input.                                                                  | `{{ TOKEN \| sha256 }}`                                              |
| `sha384`, `sha512`    | – | SHA-384/SHA-512 lowercase hex digest of text input. | `{{ TOKEN \| sha512 }}` |
| `bip39_valid`         | –                                            | Returns `true` only for a checksum-valid English BIP-39 mnemonic; the temporary normalized phrase is wiped on drop. | `{{ MNEMONIC \| bip39_valid }}`                                  |
| `luhn_valid`          | – | Returns a boolean Luhn checksum result for at least two ASCII digits; ignores ASCII spaces and hyphens. No card issuer, length or account-existence check. | `{{ MATCH \| luhn_valid }}` |
| `iban_valid`          | – | Returns a boolean for generic IBAN structure (5–34 ASCII alphanumeric characters, two letters then two digits) and MOD-97 checksum; ignores ASCII spaces and case. No country registry, country-specific length or account-existence check. | `{{ MATCH \| iban_valid }}` |
| `crc32`               | –                                            | Computes the CRC32 checksum of the input and returns a decimal value. | `{{ TOKEN \| crc32 }}` |
| `crc32_dec`           | `digits` (integer, optional)                 | Computes the CRC32 checksum and returns the last `digits` decimal characters (zero-padded). Defaults to the full value when omitted. | `{{ TOKEN \| crc32_dec: 6 }}` |
| `crc32_hex`           | `digits` (integer, optional)                 | Computes the CRC32 checksum and returns the last `digits` hexadecimal characters (zero-padded). Defaults to the full value when omitted. | `{{ TOKEN \| crc32_hex: 8 }}` |
| `crc32_le_b64`        | `len` (integer, optional)                    | Computes the CRC32 checksum, encodes the little-endian bytes using Base64, and optionally truncates to the first `len` characters. | `{{ TOKEN \| crc32_le_b64: 6 }}` |
| `microsoft_cask_checksum_valid` | – | Verifies the embedded checksum of an 84-character Microsoft legacy Common Annotated Security Key. Check the provider signature separately in the detector. | `{{ MATCH \| microsoft_cask_checksum_valid }}` |
| `hmac_sha1`           | `key` (string)                               | Computes HMAC-SHA1 over the input, returns Base64-encoded result.                                              | `{{ TOKEN \| hmac_sha1: "secret-key" }}`                             |
| `hmac_sha256`         | `key` (string)                               | Computes HMAC-SHA256 over the input, returns Base64-encoded result.                                            | `{{ TOKEN \| hmac_sha256: "secret-key" }}`                           |
| `hmac_sha384`         | `key` (string)                               | Computes HMAC-SHA384 over the input, returns Base64-encoded result.                                            | `{{ TOKEN \| hmac_sha384: "secret-key" }}`                           |
| `hmac_sha384_hex`     | `key` (string)                               | Computes HMAC-SHA384 over the input, returns lowercase hexadecimal output.                                     | `{{ TOKEN \| hmac_sha384_hex: "secret-key" }}`                       |
| `hmac_sha512`         | `key` (text string) | HMAC-SHA512 over text input; text key, standard Base64 output. | `{{ TOKEN \| hmac_sha512: "secret-key" }}` |
| `hmac_sha256_b64key`  | `key` (string, base64-encoded)               | Decodes the key from Base64 to raw bytes, then computes HMAC-SHA256. Returns Base64. Use for Azure SAS and other protocols where the signing key is base64-encoded. | `{{ to_sign \| hmac_sha256_b64key: TOKEN }}`                         |
| `random_string`       | `len` (integer, optional)                    | Generates a cryptographically-secure random alphanumeric string of the specified length (default: 32).        | `{{ "" \| random_string: 16 }}`                                      |
| `prefix`              | `len` (integer, optional)                    | Returns the first `len` characters from the string (default: full).                                            | `{{ TOKEN \| prefix: 6 }}`                                           |
| `suffix`              | `len` (integer, optional)                    | Returns the last `len` characters from the string (default: full).                                             | `{{ TOKEN \| suffix: 6 }}`                                           |
| `base62`              | `width` (integer, optional)                  | Encodes the input number as Base62, left-padding with zeros as needed.                                         | `{{ TOKEN \| crc32 \| base62: 6 }}`                                  |
| `url_encode`          | –                                            | Percent-encodes the input according to RFC 3986.                                                                | `{{ TOKEN \| url_encode }}`                                          |
| `json_escape`         | –                                            | Serializes the value as a quoted JSON string. Do not add surrounding quotes.                                 | `{{ CLIENT_ID \| json_escape }}`                                     |
| `unix_timestamp`      | –                                            | Returns the current Unix epoch time in seconds (UTC).                                                          | `{{ "" \| unix_timestamp }}`                                         |
| `unix_timestamp_ms`   | –                                            | Returns the current Unix epoch time in milliseconds (UTC).                                                     | `{{ "" \| unix_timestamp_ms }}`                                      |
| `iso_timestamp`       | –                                            | Returns the current UTC timestamp in full ISO-8601 format (may include fractional seconds).                    | `{{ "" \| iso_timestamp }}`                                          |
| `iso_timestamp_no_frac` | –                                          | Current ISO-8601 timestamp (UTC) **without** fractional seconds.                                               | `{{ "" \| iso_timestamp_no_frac }}`                                  |
| `rfc1123_date`        | –                                            | Returns the current RFC-1123 timestamp in GMT.                                                                 | `{{ "" \| rfc1123_date }}`                                           |
| `uuid`                | –                                            | Generates a random UUIDv4 string.                                                                              | `{{ "" \| uuid }}`                                                   |
| `jwt_header`          | –                                            | Builds a minimal JWT header JSON (`{"typ":"JWT","alg":…}`) and Base64URL-encodes it.                           | `{{ "HS256" \| jwt_header }}`                                        |
| `rsa_sha256`          | `key` (string, PEM)                          | Signs the input with RSA PKCS#1 v1.5 and SHA-256 (RS256); returns unpadded Base64URL. Accepts unencrypted PKCS#1/PKCS#8 RSA private keys. | `{{ signing_input \| rsa_sha256: TOKEN }}` |
| `jwt_sign` | `key` (string, PEM) | Signs a JSON claims object as a complete RS256 JWT. Accepts unencrypted PKCS#1/PKCS#8 RSA private keys; issuer and timestamps are explicit claims. | `{{ payload \| jwt_sign: TOKEN }}` |
| `replace`             | `from` (string), `to` (string)               | Replaces every occurrence of `from` with `to` in the input string.                                             | `{{ "hello world" \| replace: "world", "mars" }}`                    |
| `newline`             | –                                            | Returns a single newline character (`\n`). Useful inside YAML block scalars where a literal newline would break indentation. | `{{ "" \| newline }}`                                                |
| `base36`              | `width` (integer, optional)                  | Encodes the input number as Base36, left-padding with zeros as needed.                                         | `{{ TOKEN \| crc32 \| base36: 6 }}`                                  |


Filters such as `unix_timestamp` and `uuid` are evaluated when the template renders.
When HTTP or gRPC validation needs the same timestamp across request fields, use
`REQUEST_RFC1123_DATE` or `REQUEST_UNIX_MILLIS`.

### Signing RS256 JWTs

Use `jwt_sign` to sign a JSON claims object and produce the complete JWT in one
filter. Pass the complete PEM text as the signing key; invalid, encrypted, and
non-RSA keys produce a template error. The existing `jwt_header`, `b64url_enc`,
and `rsa_sha256` filters remain available for custom headers and signing inputs.

This header fragment uses a PEM `TOKEN` and an associated client ID as the
issuer. Match the claims, lifetime, and success response to the verifier's
documented contract:

```yaml
Authorization: >-
  {%- assign now = "" | unix_timestamp -%}
  {%- assign exp = now | plus: 300 -%}
  {%- capture payload -%}{"iss":{{ CLIENT_ID | json_escape }},"iat":{{ now }},"exp":{{ exp }}}{%- endcapture -%}
  Bearer {{ payload | jwt_sign: TOKEN }}
```

## Components and dependencies

Use `depends_on_rule` to associate supporting values from the same blob. Each
entry names a helper `rule_id` and the `variable` that receives its selected
value. Repeated occurrences of the same value count as one candidate. Use the
variable in Liquid or map it to an expression component, as in the
[complete Acme example](#betterleaks-validation-in-kingfisher-yaml).

Set `visible: false` on helpers that are not standalone findings. The CLI uses
them for association and hides them from reports by default. To inspect helpers
on synthetic fixtures, add `--include-hidden-findings` to the scan. Keep hidden
helpers in SDK results until validation is complete.

### Dependency windows and ambiguous pairs

This fragment belongs on the primary rule:

```yaml
depends_on_rule:
  - rule_id: acme.service-client-id
    variable: CLIENT_ID
    within: "2L"
```

`within` limits candidates using full regex-match spans in the same blob. Line
amounts include the primary line: `2L` allows one line before and one after a
single-line primary match; it is not a radius of two lines.

| Window | Candidate start may appear |
| --- | --- |
| `1L` | On a line covered by the primary match |
| `2L` | Up to one line before or after the primary match |
| `3L` | Up to two lines before or after |
| `+2L` | On the primary line(s) or the next line |
| `-2L` | On the primary line(s) or the preceding line |
| `8C` | From 8 bytes before the primary start to less than 8 bytes after its end |

`C` measures byte offsets, not Unicode characters. Directions also apply to `C`.
Comma-separated limits such as `2L,20C` combine line and column constraints.
`0` or an empty window allows the whole blob.

A dependency is required unless `optional: true`. A required dependency with
`within` and no candidate removes the primary finding.
Without `within`, a missing required dependency retains the finding and skips
validation with status 428. `optional: true` permits an absent dependency.

By default, multiple **distinct values** in the eligible window retain the finding
but skip validation with status 428 and an `ambiguous dependency` explanation. Kingfisher
does not send a credential to a guessed endpoint. Narrow the window or use direct
validation with explicit variables to resolve the association. Comment and README
matches can participate; dependency matching does not interpret imports or exclude
comments. A lone comment candidate is therefore still eligible.

### Opt-in candidate verification

A dependency that supplies a **credential component** can opt into bounded
try-and-verify pairing. On the primary rule:

```yaml
depends_on_rule:
  - rule_id: acme.service-client-secret
    variable: CLIENT_SECRET
    within: "5L"
    verify_candidates: true
```

Private YAML rules can enable it for typed `AWS` validation or `Http` validation
with a literal, fixed HTTP(S) URL, no Host header override, and no multipart
uploads. Supported Betterleaks expressions may call `aws.validate`, or `http.get`
and `http.post` with a provably fixed HTTP(S) origin and literal header names
without a Host override. URLs may concatenate dynamic values after a literal
prefix containing the complete origin and a slash; dynamic hosts and indirect
URL variables remain unsupported. Pure helper calls are limited to
`validate.unknown`, `bytes`, `base64.encode`, and `strings.urlQueryEscape`.
HTTP validation disables redirects for any rule with a `verify_candidates`
dependency, including findings with an unambiguous component. This keeps redirect
policy consistent when ordinary validation and candidate searches share cached
results. Discovered endpoint dependencies and
unsupported validators retain strict ambiguity handling, even if opted in.
Every ambiguous dependency must be eligible before a search starts.
Variables or helper-rule IDs naming a URL, URI, host, domain, endpoint, address,
port, or server are excluded from candidate verification even when opted in.
Typed `AWS` validation additionally accepts only `AKID` and
`AWS_SECRET_ACCESS_KEY`, the dependency variables that it consumes.

Candidates remain restricted to the dependency window and are deduplicated by
value. Matching assignment-name prefixes rank first (for example,
`kms_aws_key` / `kms_aws_secret` or `production_client_id` /
`production_client_secret`), then shared bracketed-object or INI-section context,
then byte distance. These are ordering hints, not proof of association. Failed
name matches fall back to other candidates. Multiple ambiguous components are
combined in ranked order without materializing their full Cartesian product.

A search tries at most **16 distinct combinations**, with a total time budget of
**30 seconds or `--validation-timeout`, whichever is shorter** (10 seconds by
default). At most four searches run concurrently across repositories, one
combination at a time per search. Existing request retries and provider rate
limits still apply; retries can make more than one request per combination.
The time budget includes waiting for a search slot. Each complete credential
combination uses the normal validation cache. A successful component remains
available to other findings.

Only authoritative successful validation selects a pair and clears its ambiguity.
Exhausted budgets and searches with no successful combination remain unresolved
(status 428); timeouts, throttling, and unavailable verification remain inconclusive.
They do not establish that the primary credential is inactive. `--no-validate`
leaves multi-candidate findings ambiguous, even when assignment names match.
Unselected candidate values are internal and never included in reports or generated
validation commands; the selected values obey `--redact`.

Association happens before deduplication. Identical secrets with different resolved
contexts remain separate findings, so a bare definition cannot hide a paired
occurrence. Context is not inferred across files. JSON/JSONL findings expose
`dependent_captures` (including `BASEURL` when captured) and
`ambiguous_dependencies` (variable-to-candidate-count). Resolved values are omitted
with `--redact` because components can themselves contain secrets.

For self-hosted validation, see [provider endpoint overrides](../usage/basic-scanning.md#provider-endpoint-overrides).
These global overrides apply to scanning as well as direct validation. CredentialUri
HTTP validation honors `--tls-mode off`; scan-time `lax` requires the rule's
`tls_mode: lax` opt-in, just like HTTP rules. Direct `validate` applies `lax` globally.

## Regex Authoring

Kingfisher's pure-Rust SIMD gate extracts literal anchors, prefixes, and character-run
bounds from each rule's HIR to find candidates, and `regex-automata` lazily compiles
Rust byte regexes to confirm captures. Start with the documented token
alphabet, prefix, and length. If a format is shared or generic, require enough
context to identify the credential before sending it to a verifier. See
[Why Kingfisher Is Fast Without Vectorscan](../reference/performance.md) for how anchors affect scan speed.

- Start multi-line patterns with `(?x)` for free-spacing mode. Use `(?xi)` only when the entire
  expression is intentionally case-insensitive; otherwise scope it to contextual text, for example
  `(?i:api[_-]?key)`, and keep the token format case-sensitive.
- Prefer POSIX character classes for token alphabets: use `[[:alnum:]]` for letters and digits, and
  `[[:xdigit:]]` for hexadecimal values. Add only documented extra characters, such as
  `[[:alnum:]_=-]`; do not use an alphanumeric class when the provider specifies a narrower format.
- With `(?i)` or `(?xi)`, character ranges are already case-insensitive. Do not write redundant
  ranges such as `[a-zA-Z]` or `[a-fA-F]`; use a semantic POSIX class where applicable, or a single
  range such as `[A-Z]` when the token format genuinely requires letters only.
- Put the secret in one unnamed capture and use `(?:...)` for structural groups.
  If using named captures in YAML, name the secret `TOKEN` explicitly: selection
  prefers a matched `TOKEN` (case-insensitive), then the first matched named
  group, then group 1, then the entire match. Imported TOML uses `secretGroup`.
- Lookaround and backreferences are not supported. Use bounded context, `min_entropy`, and
  `pattern_requirements` to reduce false positives instead of lookahead or lookbehind.
- Bound flexible separators and cross-line context (for example, `(?:.|[\n\r]){0,32}?`) so a rule
  cannot consume an unbounded region of a file. Prefer a provider prefix, field name, or assignment
  delimiter over a broad keyword alone.
- Include synthetic positive and negative fixtures for near misses, not just
  unrelated text. Do not infer a new token format from a redacted mask alone.

### POSIX Character Classes

Kingfisher's Rust regex engine supports POSIX character classes inside bracket expressions, written as
`[[:name:]]`. These are the classes relevant to rule authoring:

| Class        | Matches                         | ASCII equivalent          |
| ------------ | ------------------------------- | ------------------------- |
| `[:alnum:]`  | Letters and digits              | `[a-zA-Z0-9]`             |
| `[:alpha:]`  | Letters only                     | `[a-zA-Z]`                |
| `[:digit:]`  | Digits                          | `[0-9]`                   |
| `[:lower:]`  | Lowercase letters only          | `[a-z]`                   |
| `[:upper:]`  | Uppercase letters only          | `[A-Z]`                   |
| `[:xdigit:]` | Hexadecimal digits              | `[0-9A-Fa-f]`             |
| `[:blank:]`  | Space and tab                   | `[ \t]`                   |
| `[:space:]`  | Whitespace                      | `[ \t\r\n\v\f]`           |
| `[:punct:]`  | Punctuation characters          | `[\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]` |
| `[:graph:]`  | Visible characters (no space)    | `[\x21-\x7E]`             |
| `[:print:]`  | Printable characters            | `[\x20-\x7E]`             |
| `[:cntrl:]`  | Control characters              | `[\x00-\x1F\x7F]`         |

Combine classes inside one pair of brackets, for example `[[:lower:][:digit:]]`
for lowercase ASCII letters and digits. With `(?i)`, both `[:lower:]` and
`[:upper:]` match either case.

## Character Requirements

Use `pattern_requirements` to impose character counts and reject known placeholders
after regex matching. All fields are optional. For example, this block counts ASCII
digits and letters, and treats only `$`, `%`, and `^` as special characters:

```yaml
pattern_requirements:
  min_digits: 1
  min_uppercase: 1
  min_lowercase: 1
  min_special_chars: 2
  special_chars: '$%^'
  ignore_if_contains: ['placeholder']
```

Without `special_chars`, Kingfisher counts common ASCII punctuation, not spaces.
`ignore_if_contains` checks trimmed, non-empty terms as case-insensitive substrings,
not whole tokens. Pick narrow placeholder markers: a real secret containing one
is also filtered. `scan --no-ignore-if-contains` disables only that exclusion;
character counts, entropy and checksums still apply.

Requirements run on the selected secret when the pattern has one unnamed
capture or no captures. If the pattern has a named capture or multiple capture
groups, they apply to the full regex match, including any matched context.

## Checksum Intelligence

`pattern_requirements.checksum` renders `actual.template` and `expected` with
Liquid and compares the resulting strings. Both templates receive `MATCH` (the
[requirement input](#character-requirements)), `FULL_MATCH` (capture zero), and
named captures under their original names and uppercase aliases. For a format
with an embedded digest, render the captured digest as `actual.template` and
compute `expected` from the captured payload using the documented algorithm.

`actual.requires_capture` names a capture that must have matched, using its
original regex name. `skip_if_missing` defaults to `false`; set it to `true`
only if a missing required capture or missing match context is an acceptable
legacy case. It does not waive a template error or a checksum mismatch.

### Example: Luhn and IBAN checksums

To use a boolean checksum filter, compare the rendered result with the quoted
string `'true'`. This complete example uses a public test number and a one-digit
checksum failure:

```yaml
rules:
  - name: Example payment card
    id: acme.structured.card
    pattern: '\bcard[=: ]+([0-9](?:[ -]?[0-9]){12,18})\b'
    pattern_requirements:
      checksum:
        actual:
          template: '{{ MATCH | luhn_valid }}'
        expected: 'true'
    examples:
      - 'card=4111 1111 1111 1111'
    negative_examples:
      - 'card=4111 1111 1111 1112'
```

For IBANs, use `iban_valid` with a suitable regex. It checks generic IBAN
structure and MOD-97, not country-specific lengths or account existence.
Checksums reject malformed values offline; they never establish that a
credential or account is active. See the [complete Luhn and IBAN fixture](https://github.com/mongodb/kingfisher/blob/main/python/examples/structured-data.yml)
and the [Python example](https://github.com/mongodb/kingfisher/blob/main/python/examples/pattern_requirements.py).
