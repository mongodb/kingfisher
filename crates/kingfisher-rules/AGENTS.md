# Rules compatibility

Follow the repository `AGENTS.md`. Existing Kingfisher YAML and Betterleaks TOML rules must
continue to load and work without edits. New fields need backward-compatible defaults and
must not silently change legacy validation/revocation behavior. Test unmodified legacy inputs.

HTTP fallback profiles are optional, limited to two, and require runtime opt-in. Their
`reuse_primary_validation_logic` and `reuse_primary_revocation_logic` booleans default to false. Validation
reuse replaces only the primary HTTP URL; otherwise a complete HTTP validation is required.
Revocation reuse requires explicit replacement URL(s), preserving the original HTTP action
or multi-step program. Otherwise use an independent action or leave revocation unavailable.
Never implicitly inherit revocation or try alternative mutation targets. The CLI opt-in is `--fallbacks`.
Describe reuse as sharing logic while explicitly replacing the target URL(s), never copying
the primary destination.
Keep legacy scalar/list HTTP URL inputs readable; do not migrate the bundled detection catalog
just to enable optional fallback behavior.

## Automating rule authoring

1. Read the request and the [custom-rule walkthrough](../../docs/RULES.md#ask-an-agent-to-add-a-rule).
   Compare the [catalog](../../docs-site/docs/rules/builtin-rules.md) with the requested
   format. Put custom rules in a dedicated pack such as `custom-rules/<org>/`, outside
   `data/`, `generated/` and `custom-rules/llm-providers/`. That last directory is a
   generator input. Record the coverage needed to retire a temporary rule.
2. Establish the credential format from provider documentation, versioned API specs, pinned
   official SDKs or service source, and authorized disposable keys. Write detection expressions
   and derive request logic from the provider contract. For coverage comparisons, use public
   detector names and IDs.
   Keep new custom and first-party rule logic independent of other scanner implementations.
   A shared format or endpoint needs evidence in an earlier vendor or Apache-2.0-compatible
   source. Do not use Titus as a rule implementation source.
3. Use the Kingfisher rule format for custom YAML with Kingfisher-specific capabilities, or
   Betterleaks TOML for rules intended to move upstream. Use one reported secret capture,
   provider-specific context for generic-looking values, and hidden components for supporting
   values. Bound the association window to the same blob. Exercise both orders for split
   credentials, missing or conflicting components, lookalike hosts, and wrong lengths.
   Include synthetic positive and negative examples. Label the lengths, alphabets, and
   entropy thresholds that are detection heuristics in the provenance notes.
   Cover documented credential placements such as environment assignments, SDK parameters,
   CLI flags, and host-bound headers where useful. Add an offline checksum only when a
   published algorithm and independent test vectors establish how to verify it.

## Validation and revocation

- Prefer a documented, inexpensive, read-only request to a first-party endpoint. Probe it
  anonymously and with a synthetic invalid credential. A public `200` response cannot
  establish that a candidate is active. Confirm the authenticated response shape as well as
  the status. Mark a credential inactive only on documented or reproduced authentication
  failures. Preserve permission, billing, rate-limit, service, and ambiguous responses as
  inconclusive unless the vendor's contract establishes otherwise.
- Prefer the rule format's HTTP or gRPC validation. Use an Expr validator when precise
  response classification or runtime input checks require it. Fix the destination in the
  rule where possible. For resource-specific endpoints, constrain extracted and caller-supplied
  inputs before constructing the URL. Test the direct `validate` path because it bypasses
  detection. Keep redirects disabled for credential-bearing requests.
- Add revocation only when the vendor supports a credential-specific action and the rule can
  identify the exact credential to mutate. Bind required management credentials and IDs
  explicitly. Fail before mutation if selection is ambiguous or any required input is absent.
  Keep revocation on the explicitly selected target. Confirm completion using the documented
  result or a read-only verification request. Leave the rule without `revocation:` when the
  supported operation requires a human console or identity the rule cannot safely establish.

## Testing a custom rule pack

From the repository root, set `RULES_PATH` to the pack and `FIXTURE_PATH` to a
separate synthetic input. Use the checkout's CLI when available. For YAML with
examples, add `--warnings-as-errors` to `rules check`. Custom TOML has no
inline examples and the resulting missing-examples warning is expected.

```sh
kingfisher rules check --rules-path "$RULES_PATH" --load-builtins=false --no-update-check
kingfisher scan "$FIXTURE_PATH" --rules-path "$RULES_PATH" --load-builtins=false \
  --no-validate --format toon --no-update-check
```

- `rules check` tests individual examples through the detection filters. Scan fixtures to
  check actual reported captures, dependency resolution, ambiguity, and co-loading with the
  relevant built-ins. Check positives (exit `200`) and negatives (`0`) separately. Inspect
  exact captures only on synthetic inputs. Add `--redact` for sensitive material. For a helper,
  use `--include-hidden-findings` on a synthetic fixture to see its match.
- Replay provider-shaped responses against a local stub with a temporary copy of the rules
  pointed at loopback and internal IP access allowed only for that test. Assert the request
  method, path, headers, target selection, and result. Exercise success, malformed success,
  rejection, throttling, and redirects as appropriate. Confirm revocation sends exactly the
  expected mutation and sends none when required inputs are missing or ambiguous.
- For live checks, use only specifically authorized test accounts and disposable credentials.
  Use the operator-approved test inbox and tools for enrollment and cleanup. Where available,
  use `agent-browser` for vendor dashboards, `agent-desktop` for native interactions, or the
  Chrome extension for an authorized signed-in browser session. Stop at any required consent,
  identity verification, payment, or key-creation action that lacks the applicable approval.
  Run detection and validation on the issued credential and record its shape and outcome
  without its value. With approval, revoke only the disposable key and verify the same key
  becomes inactive. A dashboard revocation tests the credential lifecycle. Label it as
  dashboard revocation in the results.
- Feed secrets to `kingfisher validate` or `kingfisher revoke` with `-` for stdin and use
  `--rules-path "$RULES_PATH" --no-builtins --rule "$RULE_ID" --format toon --no-update-check`.
  Use explicit `--var` names for non-secret supporting inputs. When testing through a scan,
  keep fixture files private and temporary. Keep live keys and full responses out of command
  arguments, logs, examples, source control, and recordings. Remove the temporary material
  after testing. Report exactly which live and offline checks ran, with any remaining blockers.

## Recording source provenance

- Record why a provider or credential family was selected. Cite the issue, dated market
  ranking and metric, or maintainer request that informed the choice. Keep a dated
  provider-level snapshot when using a ranking. Label rankings that corroborated or
  prioritized an existing request and catalogs checked for overlap. Keep selection evidence
  distinct from the vendor evidence for the rule's implementation.
- Keep a provenance record beside a custom pack, for example the
  [LLM provider rule notes](../../custom-rules/llm-providers/PROVENANCE.md). For each rule ID,
  including helpers, record the input format evidence, independently chosen constraints,
  validation and revocation contracts, source links, and review date. Include `references` in
  every custom and first-party YAML rule, including helpers. Custom TOML rejects this key.
  Record its sources in the adjacent provenance notes. Prefer GitHub permalinks to the exact
  vendor SDK, CLI, or service code. Use a full commit SHA and line ranges for the relevant
  key format, authentication, request, or response. Cite official API documentation when it
  supplies additional contract details. The bundle supplies pinned upstream detector references.
  Add vendor `references` to an imported capability overlay for any validation, analysis, or
  revocation behavior it introduces. Record documentation-only evidence when applicable.
- Record whether the source established an API contract or contributed actual code. Before
  citing source code as implementation evidence, check the license that applies to that file
  at its pinned revision, including any package-level or file-level terms. Use official API
  documentation or a compatible SDK when the applicable source license is restricted or
  unverified. For implementation reuse, record the exact file, revision, Apache-2.0-compatible
  license, and required attribution. Version the rule, source notes, and sanitized tests together.
- Record observed evidence separately from source claims. Include the test type, credential
  format, method and destination, status and the minimal response fields that establish the
  result. Record issued-key testing, synthetic negative controls, and local replay as distinct
  evidence. Omit account identifiers, live secrets, request cookies, and private response data.
- For an enrollment pass, keep one row per provider with the UTC creation time or the latest
  signup observation. Record whether the account was created, blocked, or unconfirmed, and
  the disposable key's validation, revocation, and post-revocation outcomes. Identify paid
  gates and routes you did not exercise. Use public URLs for references.
- HTTP record/replay tools such as [go-vcr](https://github.com/dnaeon/go-vcr) can supply
  reproducible behavior tests. Keep the source references even when retaining a recording.
  Use a local mock or a separately sanitized recording with the Rust validator. Filter by
  allowlisting the necessary fields before anything is written, then verify the saved fixture
  contains only synthetic or redacted values. Signed commits can authenticate the revision
  that contains the rule and its evidence.

## Built-in catalog

- Exclude all filename-only/path-only detectors from built-in imports, including upstream rules
  with a path but no content regex. Do not add them to the bundle or rely on runtime exclusions.
- Preserve content detectors that also restrict matching by path. Keep filename-only support
  available for explicit custom Kingfisher YAML and Betterleaks TOML rules, including their
  native callback-budget safeguards.
- Generally useful detectors and validation improvements must go upstream to Betterleaks.
  Direct first-party rules in `data/kingfisher-rules.yml` are rare exceptions requiring a
  specific reason that requires shipping in Kingfisher itself, source/license provenance,
  tests, and a retirement condition in `data/kingfisher-rules.md`. Convenience or an
  unsubmitted upstream change is not sufficient. Prefer the pinned Betterleaks detectors for
  a provider over its first-party rules, even when the Betterleaks coverage or validation
  is narrower. Remove the first-party rules and their unused helpers.
- First-party exceptions feed the same maintainer-generated bundle, readable catalogs,
  provenance, notices, and verification pipeline as imported detectors. Do not add another
  catalog or runtime loader. Keep `generic-password` and `generic-username` excluded;
  import `generic-api-key` at static low confidence without its confidence-upgrade branch.
  Keep `generic-credential-uri` at medium; do not classify all generic rules as low. Default
  CLI/Python/Node medium selection excludes `generic-api-key` before native compilation;
  explicit low selection opts in.
- Confidence is configured per rule, never changed by a filter or candidate. Keep legacy custom
  one-string `setConfidence(...)` and `filter.setConfidence(...)` calls loadable as inert value
  passthroughs. Preserve rejection predicates and credential-association helpers; do not restore
  upgrade/demotion state, dynamic-confidence selection bypasses, or per-finding confidence variants.

## Vectorscan compilation budget and proactive gating

Upstream Betterleaks updates can introduce regex templates—especially multi-line block-context
alternation branches with duplicated balanced-quote/bracket matchers inside bounded loops or
deeply nested quantifiers—that silently multiply cold Vectorscan compilation time, inflate
`.vscdb` cache files, or fail mid-compile with `Pattern is too large` (`--confidence low` retry
penalties) even when every functional detection test passes.

- **How native gating works (`src/native_pattern_variants.rs`, `src/rules_database.rs`)**:
  - `proactive_native_pattern` prefers endpoint-preserving `ExactSuperset` simplification
    (`simplify_single_line_subtrees`): replacing high-cost nullable, assertion-free,
    newline-free nested repetitions (such as balanced quote/bracket single-line matchers inside
    `{0,8}?`) with `[^\n]*` while preserving structural headers (`{`, `[`, `:`), line-count
    bounds, keyword anchors, delimiters, and exact secret captures + trailing boundaries.
    `ExactSuperset` compiles with `Flag::default()` and `uses_vectorscan_prefilter = false`,
    keeping bounded confirmation and avoiding whole-buffer Rust regex replays and
    `chunked_prefilter_scanners()` overhead on `> 8 MiB` blobs.
  - Only when a pattern still exceeds proactive cost thresholds after single-line
    simplification (for example multi-line bounded repetitions in `betterleaks.generic-api-key`
    under `--confidence low`) does `proactive_native_pattern` fall back to a `ReplayGate`
    (`Flag::SINGLEMATCH` + whole-buffer Rust confirmation), with `chunked_prefilter_pattern`
    deriving a compact keyword gate for branch-compacted replay rules.
  - Do **not** push large sets of default-confidence multi-line rules onto `ReplayGate` or
    drop structural header delimiters (`{`, `[`, `:`): unbounded cross-line `[\s\S]*?` replay
    gates and `chunked_prefilter_scanners()` trigger whole-blob Rust regex replays on large
    files and regress repository scan speed by 2× or more.
  - Non-size compile errors on a proactive pattern fall back defensively to compiling the exact
    pattern before escalating to size-overflow fallbacks.
- **Soundness and cache invariants**:
  - Every `ExactSuperset` must satisfy `L(original) ⊆ L(native)` **with identical match end
    offsets** (so bounded confirmation sees every true match endpoint). Preserve
    case-sensitivity and `(?s)` dot-matches-newline flag scopes, skip Unicode-disabled
    (`(?-u)`) subtrees, and never simplify assertions or newline-matching subtrees to `[^\n]*`.
  - Every `ReplayGate` must be a sound over-approximation of the original Rust confirmation
    regex: preserve case-sensitivity flag scopes (`(?i)` / `(?-i)`), skip `(?-u)` branches
    when compacting with `[\s\S]*?`, preserve original literal escape forms under `(?x)`, and
    never drop required keyword/delimiter anchors.
  - Whenever native pattern derivation, flags, or serialized database layout changes, bump
    `CACHE_FORMAT_VERSION` in `src/rules_database.rs` so existing `.vscdb` caches rebuild cleanly.
- **Check on every Betterleaks, rule, or catalog update**:
  1. Run `cargo test -p kingfisher-rules proactive_gates` to verify single-pass zero-retry
     Vectorscan compilation, zero `ReplayGate` rules at default confidence, zero
     `ApproximateGate` fallbacks, and example/endpoint parity across all built-in rules.
  2. Always run release scans with `--rule-stats` (for example against a large repository and
     `> 8 MiB` blobs with `--no-validate`) and compare before/after per-rule slowest and average
     confirmation/filter timings alongside overall warm scan throughput, cold rule-cache
     compilation time, and `.vscdb` size (both default and `--confidence low` with an empty
     `KF_RULE_CACHE_DIR`). `--rule-stats` surfaces per-rule confirmation/filter regressions and
     noisy native gates immediately even when aggregate tests pass.
  3. If `--rule-stats` shows per-rule confirmation regressions, or if cold compile time, `.vscdb`
     size, or warm scan throughput regresses materially (or any built-in rule triggers a compile
     retry, `ApproximateGate` fallback, or unexpected `ReplayGate` mode), inspect per-rule
     Vectorscan and confirmation costs and extend `native_pattern_variants.rs` (with soundness
     tests and a `CACHE_FORMAT_VERSION` bump if needed) rather than accepting a regression.

## Migrating first-party rules to Betterleaks

Kingfisher baselines suppress findings by `finding_fingerprint`, which hashes
`(finding_value, origin_type, offset_start, offset_end)` without `rule_id`
(`crates/kingfisher-scanner/src/primitives.rs`), using the captured secret span
(`matching_input_offset_span`) rather than the full regex match. Because `rule_id` is excluded from
the fingerprint and `--manage-baseline` updates `rule_id` in place while preserving `first_seen_at`,
renaming a rule from `kingfisher.*` to `betterleaks.*` preserves existing baselines automatically
**as long as the 4 edge cases below are handled**:

1. **Capture-span or secret-value drift breaks `finding_fingerprint`**:
   - If the replacement `betterleaks.*` rule captures a different substring (for example, adding or
     dropping a prefix, including quotes/assignment text, or capturing a different half of an
     `id:secret` pair), both `finding_value` and `(offset_start, offset_end)` change and existing
     baselines stop suppressing those findings.
   - Align `secretGroup` in the upstream Betterleaks PR so it captures the exact same secret
     substring as the retiring `kingfisher.*` rule.
   - Before deleting a `kingfisher.*` rule, check its positive examples against the replacement.
     Verify that shared matches preserve `(secret_value, offset_start, offset_end, finding_fingerprint)`.
     Document formats the upstream rule misses and changes to its validation contract. These
     differences do not justify keeping a parallel first-party provider rule.
   - If a span change is unavoidable, document its baseline impact and test the migration.
     Selector aliases alone cannot rewrite fingerprints. Do not suppress other findings
     simply because they share a path and line.
2. **CLI and config rule selectors (`--rule`, `--exclude-rule`, `rules.disabled`)**:
   - Map retired credential selectors with a replacement in `data/legacy-rule-aliases.yml`.
     Unqualified entries map `kingfisher.<family>` (including a legacy ordinal suffix) for scans.
     Use a fully qualified key for an exact alias that is also safe in direct commands.
     The loader warns on alias use, and `legacy_aliases_all_resolve_against_the_builtin_catalog`
     guards against target drift. Do not alias a helper or an unsupported credential to
     a different credential type.
3. **Direct `validate --rule` and `revoke --rule` selectors**:
   - Direct commands share the exact alias resolver in `src/rule_loader.rs`. Do not forward
     direct commands when the replacement would bypass an input or target safety guard.
     Document which new ID operators must select explicitly in that case.
4. **SARIF / Code Scanning alert identity**:
   - Kingfisher SARIF emits the same rule-independent `partialFingerprints.fingerprint`
     (`src/reporter/sarif_format.rs`), but GitHub Code Scanning keys alert continuity on
     `(ruleId, partialFingerprints)`. Renaming `ruleId` can therefore open new Code Scanning alerts
     for existing findings; call out retired `kingfisher.*` → `betterleaks.*` IDs in release notes.
