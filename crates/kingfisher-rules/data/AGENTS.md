# AGENTS.md

Guidance for agents working on Kingfisher's built-in rule import configuration.

## Scope

- Applies to files in `crates/kingfisher-rules/data/`.
- The repository-root `AGENTS.md` still applies unless this file provides more specific guidance.
- Related implementation lives in `../build_support/betterleaks.rs`; runtime behavior is defined by
  the rule schema and validator dispatch outside this directory.
- Veles import implementation lives in `../build_support/veles.rs`.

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

- Read [Custom Rules for Kingfisher](../../../docs/RULES.md) before generating or editing custom
  rules. It documents the Kingfisher rule format, with schema and examples for detection,
  validation, revocation, components, and checksum requirements.
- Kingfisher fully supports both the **Kingfisher rule format** (`.yml`/`.yaml`) and
  **Betterleaks TOML** (`.toml`). Either format may be used for shared or private custom rules.
  Call the YAML format the Kingfisher rule format, without a version or legacy qualifier.
- For Kingfisher YAML, define a top-level `rules:` list, use an organization-specific rule ID,
  and put the reported secret in one unnamed capture. Follow the linked schema for optional
  validation and revocation. Include matching examples and negative test cases as appropriate.
- For Betterleaks TOML, use the supported upstream schema; custom IDs receive the `custom.`
  namespace automatically. Contribute generally useful built-in detectors to Betterleaks first.
- Load either format with `--rules-path <file-or-directory>`. Directories may contain both formats,
  and `--rules-path` may be repeated. Custom rules augment built-ins unless `--load-builtins=false`.
- Verify from the workspace root with
  `kingfisher rules check --rules-path <file-or-directory> --load-builtins=false --no-update-check`,
  then scan a fixture with the same rule path and `--format toon --no-validate` to check detection.
- Keep custom rule files separate from this directory's built-in import configuration and
  operational overlays. The overlay restrictions below do not limit custom-rule authoring.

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
- Every overlay entry must exist in the pinned Betterleaks source revision. Prefer a released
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
  Betterleaks.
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
  when MkDocs is installed. Normal Cargo builds do not regenerate the prepared rules.
- Commit the input changes and generated bundle, provenance, archived sources, notices, and
  rule listing together. Never edit generated hashes by hand. Finish with
  `python3 scripts/update-rule-bundle.py --check`; see the root AGENTS.md catalog-update checklist.
- Run `cargo test -p kingfisher-rules` for every overlay or importer change. This verifies that
  overlay IDs exist in the pinned catalog and that generated rules deserialize.
- Run the narrowest relevant validator or scan integration test when a binding changes runtime
  behavior.
- Run `git diff --check` before finishing.
