# AGENTS.md

Guidance for agents working on Kingfisher's built-in rule import configuration.

## Scope

- Applies to files in `crates/kingfisher-rules/data/`.
- The repository-root `AGENTS.md` still applies unless this file provides more specific guidance.
- `../build_support/imported_capabilities.rs` reads the overlay. See
  `../build_support/betterleaks.rs` and `../build_support/veles.rs` for the source adapters,
  `../src/rule.rs` for the runtime schema, and `../../kingfisher-scanner/src/validation/` for execution.

## Purpose

`imported-rules-capabilities.yml` is the operational overlay for imported rules. Its `betterleaks`
and `veles` sections augment pinned upstream detectors with Kingfisher-specific validation,
access-map, revocation, confidence, authority, and narrow filter behavior. It is not a second rule
catalog.

`veles-rules.yml` pins an OSV-SCALIBR commit and allowlists Veles plugin IDs for maintainer-time import.
Veles is Go source rather than a declarative catalog, so every selected ID must have an explicit,
fail-closed adapter in `build_support/veles.rs`.

`kingfisher-rules.yml` contains only rare first-party exceptions that have a specific reason
requiring direct inclusion in Kingfisher. `kingfisher-rules.md` records each exception's reason,
source/license provenance, test coverage, and retirement condition. These inputs feed the
same generated bundle and readable catalogs as imported rules, without another runtime loader.

## Custom Rule Authoring

For shared or private detectors, use the [custom rule walkthrough](../../../docs/RULES.md#write-and-test-a-detection-rule)
and [rule provenance and tests](../AGENTS.md#testing-a-custom-rule-pack). Both Kingfisher YAML
and Betterleaks TOML work with `--rules-path`. Keep independent packs outside this directory
and the bundled `custom-rules/llm-providers/`. The overlay restrictions below apply only
to built-ins.

## Ownership Boundaries

- Generally useful detection regexes, components, descriptions, and validation improvements
  must go upstream to Betterleaks. Direct first-party inclusion must be rare and have a specific
  documented reason requiring shipping in Kingfisher itself; convenience or an unsubmitted
  upstream change is not sufficient. When Betterleaks supplies a provider-specific detector
  for a first-party provider, ship only the Betterleaks rules for that provider, even if
  coverage or validation is narrower. Keep `generic-password` and `generic-username` excluded;
  import `generic-api-key` at static low confidence without its confidence-upgrade branch.
  Keep `generic-credential-uri` at medium; do not classify all generic rules as low. Default
  CLI/Python/Node medium selection excludes `generic-api-key` before native compilation;
  explicit low selection opts in.
- All confidence classifications are static. Remove unused confidence-only computations from
  built-in imports while retaining every rejection predicate and credential-association helper.
  Legacy custom one-string `setConfidence(...)` and `filter.setConfidence(...)` calls remain
  inert value passthroughs, never a mechanism to override configured confidence.
- Do not copy or redefine Betterleaks detectors in the overlay.
- Do not select or import filename-only/path-only detectors for the built-in catalog. A filename
  alone is not secret evidence; filter these rules during import rather than disabling them at
  runtime. Content detectors with path restrictions remain eligible. This policy does not remove
  support for explicit custom YAML/TOML filename-only rules.
- Use exact, unqualified upstream IDs such as `mongodb-connection-string`; the importer adds the
  `betterleaks.` namespace.
- Each overlay entry must exist in its pinned source. For Veles, use the selected plugin ID.
  For Betterleaks, prefer a released
  Betterleaks version; when the latest release lacks a detector Kingfisher ships, use the immutable
  full commit pinned by `tools/rule-bundle/src/main.rs` and document the reason and digest. Never target `main` or a
  floating ref.
- Keep `imported-rules-capabilities.md` synchronized with supported overlay fields and syntax.
- Keep Veles revisions pinned to a full commit hash. Never import from `main`.
- Add only Veles detector families whose live-validated coverage Betterleaks lacks at the pinned
  release, including detector-only Betterleaks equivalents.
- Do not add Veles custom-rule loading or expose the Veles config at runtime.

## Validation Policy

- Preserve an upstream Betterleaks validation expression when it already models the credential
  correctly. Do not replace it merely because a similarly named Kingfisher validator exists.
- Add typed validation only when the detector's reported secret and components exactly match the
  validator's input contract and the typed family adds reusable semantics.
- The overlay currently accepts scalar `Assumed`, `JWT`, `MongoDB`, and `CredentialUri` validation
  plus configured `Ethereum` validation with `private_key`, `public_key`, or `mnemonic` content.
- Typed validation cannot be combined with an upstream `validate` expression or
  `validation_override`. The importer rejects this combination.
- Access-map and `revocation_bindings` metadata currently require Betterleaks expression
  validation. Do not convert such a rule to typed validation without first preserving that
  capability path in the importer and runtime.
- Keep AWS, GCP, and Azure Storage rules on their Betterleaks helper expressions unless their input
  adaptation, result classification, and operational metadata are demonstrably preserved.
- Do not expose provider-specific `Raw`, generic `Http`, or `Grpc` validation through this overlay
  without a concrete pinned detector need and corresponding importer, documentation, and tests.
- Offline validation such as `Ethereum` establishes valid key material or derives an identifier; it
  must not claim that an account or credential is active.

## Operational Fields

- Use `authoritative: false` when successful validation cannot establish that a broad detector is
  an active credential.
- Use `confidence` only for a deliberate Kingfisher classification correction.
- Keep `filter_override` narrow and operational. General false-positive improvements belong in
  Betterleaks. Review and renew `filter_override` entries whenever new rules are added or the
  pinned Betterleaks import is updated: retire overrides now handled upstream, verify existing
  overrides against changed upstream regexes/captures/filters, and assess new rules for narrow
  false-positive overrides.
- Use `validation_override` only to replace an unsafe or incompatible pinned upstream expression,
  and preserve equivalent valid, invalid, and unknown classifications.
- Add access mapping only when validated evidence can be safely translated to an existing handler.
  Map component inputs explicitly and set `reachable_2xx` only when reachability is meaningful.
- Add revocation only when the provider offers a safe, reliable credential-specific operation.
  Bind every required secret and variable explicitly.
- Put Veles operational metadata in the `veles` overlay section, not in its Rust source adapter.
- Never include live credentials, private keys, tokens, or sensitive response bodies in fixtures,
  comments, documentation, or generated evidence.

## Implementation Changes

- Extend source-specific overlay deserialization and generated serialization in
  `../build_support/betterleaks.rs` or `../build_support/veles.rs` when adding syntax.
- Keep generated types aligned with `../src/rule.rs`; the emitted YAML must deserialize into the
  production rule schema.
- Check runtime input names and semantics in `../../kingfisher-scanner/src/validation/` and
  `../../../src/validation.rs` before binding a typed validator.
- Add a focused importer test and an end-to-end generated-catalog assertion in
  `../src/defaults.rs` for new capability kinds or bindings.
- Avoid broad schema expansion for a single provider. Prefer Betterleaks expressions, then an
  existing typed family; reserve new typed families for stable reusable protocols.

## Verification

- Run `cargo fmt --all` after Rust changes.
- From the workspace root, run `python3 scripts/update-rule-bundle.py` after overlay/importer
  or first-party source changes. Use `--refresh` when pins, Veles selections, or required upstream
  files change.
  This regenerates and verifies the bundle, runs the rule/importer tests, and rebuilds docs
  when `uv` is installed. If you edited `imported-rules-capabilities.md`, first refresh its
  site copy with `uv run docs-site/scripts/prepare-docs.py`. Normal Cargo builds embed the
  prepared rules unchanged.
- Commit the input changes and generated bundle, provenance, archived sources, notices, and
  rule listing together. Never edit generated hashes by hand. Finish with
  `python3 scripts/update-rule-bundle.py --check`; see the root AGENTS.md catalog-update checklist.
- Run `cargo test -p kingfisher-rules` for every overlay or importer change. This verifies that
  overlay IDs exist in the pinned catalog and that generated rules deserialize.
- When updating the pinned Betterleaks revision, also verify SIMD gate selectivity,
  confirmation performance (`kingfisher scan --rule-stats`), cold startup time, peak RSS,
  and warm scan throughput per
  [SIMD gate guidance](../AGENTS.md#simd-gate-budget-and-confirmation-performance).
- Run the narrowest relevant validator or scan integration test when a binding changes runtime
  behavior.
- Run `git diff --check` before finishing.
