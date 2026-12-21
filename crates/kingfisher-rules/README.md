# kingfisher-rules

Rule definitions and compiled rule database support for Kingfisher.

The public Rust API follows semantic versioning and requires Rust 1.99+.
Breaking API changes require a new major version; catalog updates may change which
secrets are detected without changing the Rust API.

**No Git executable required.** The built-in rule catalog ships with the crate and loads locally.

```toml
[dependencies]
kingfisher-rules = "4.1.0"
anyhow = "1"
```

```rust
use kingfisher_rules::{get_builtin_rules, RulesDatabase};

let rules = get_builtin_rules(None)?;
let database = RulesDatabase::from_rule_collection(rules)?;
assert!(database.num_rules() > 0);
# Ok::<(), anyhow::Error>(())
```

Preserve collection metadata with `from_rule_collection`; converting a loaded
collection to a bare vector discards its database-level source prefilter.
For [custom rules](../../docs/RULES.md#write-and-test-a-detection-rule), use
`Rules::from_paths`, `Rules::from_toml_file`, or
`Rules::from_yaml_file`. Programmatic private rules can start with
`RuleSyntax::new(id, name, pattern)` and compile via `RulesDatabase::from_rules`.
Construction and compilation do not run validation or contact providers.
Compilation is fallible and relatively expensive: compile once, share with `Arc`,
and reuse. Vectorscan is a native build dependency.

Shared [cryptographic rule helpers](../../docs/RULES.md#cryptographic-authentication)
cover ECDH/ECDSA, AES-GCM, HKDF/PBKDF2, Ed25519, random bytes and constant-time
comparison. Liquid binary filters use standard Base64; Betterleaks expression
functions use raw bytes. See the [complete Liquid/Expr scaffold](../kingfisher-scanner/examples/rules/cryptographic-auth.yml).
Execute validation with `kingfisher-scanner` and its `validation` feature; loading
rules never performs live authentication. Existing YAML/TOML needs no edits.

To persist the main Vectorscan database across processes, use
`RulesDatabase::from_rule_collection_with_cache(rules, &RuleCacheConfig::from_dir_or_env(None))`.
This honors `KF_RULE_CACHE_DIR` or a per-user OS cache directory;
`RuleCacheConfig::new(path)` selects an explicit directory. If no user directory is
available, caching is disabled; it never falls back to a shared temporary directory.
Cache failures fall back to compilation and writes are best effort. Confirmation
regexes and path/finding filters still initialize per database. Ordinary uncached
constructors retain their behavior.

`database.cache_status()` distinguishes `RuleCacheStatus::Loaded`, `Stored`, and
`Bypassed`. Use it when explicitly prewarming an image must persist the database;
the CLI's `rules compile-cache` fails if compilation succeeded without a usable
cache entry. Ordinary scan commands continue when caching is unavailable.

Treat the cache as trusted native bytecode. New Unix cache directories and entries
use modes `0700` and `0600`. Existing locations must be owned by the current user,
with no group/other write access, and their ancestors must prevent substitution.
Symlink entries are rejected. On Windows, the cache directory and files must be
owned by the current user; DACLs permit writes by that user, Administrators and
SYSTEM. New Windows directories and entries receive the process user SID as owner
at creation, including when running as SYSTEM. Existing paths must satisfy the
same ownership and DACL checks. Protected ancestors may also be owned or maintained
by TrustedInstaller; other accounts must not be able to replace the cache.
Reparse points are rejected.
Unsafe or unverifiable directories are ignored and rules compile without using disk caching.
Read permission alone does not invalidate an otherwise protected cache.
Ownership is a check of the deployed filesystem, not part of the cache key or
serialized database. A container may compile as root during image construction,
then copy the directory and all entries with `COPY --chown=<runtime-uid>:<runtime-gid>`.
The same image can run on another host as that UID, including with a read-only
filesystem when the entry is compatible. See the
[Python container example](../../python/examples/rule_cache.Dockerfile).

Each entry includes a SHA-256 of the serialized database, checked before native
deserialization. This detects corruption; it does not authenticate data written by
the same user or a privileged administrator. Protect that account and its cache
directory as you would the executable or installed SDK itself.

Entries are keyed by ordered rule patterns, cache format, exact binding/native crate
versions, full engine build version, architecture, pointer width, and endianness.
Reuse entries from the same deployed CLI binary or SDK wheel. Compatibility across
different native builds or operating systems is not guaranteed. Native CPU/version
rejection falls back to compilation, so an incompatible cache cannot prevent scanning.
Externally supplied or patched engines that preserve the same runtime version string
cannot be distinguished by that identity. Give each such engine build a separate
cache directory, or use the uncached constructors.

This crate provides:

- rule syntax and rule model types
- Kingfisher YAML and Betterleaks TOML loading for custom rules
- one embedded database generated from pinned Betterleaks and selected Veles detectors,
  plus rare documented first-party exceptions
- `RulesDatabase` compilation for scanning engines

Normal builds embed `generated/builtin-rules.gz` without fetching rule sources or
writing documentation. For custom TOML with `[extend]` and `useDefault = true`,
`data/betterleaks.toml.gz` supplies the exact pinned defaults offline.
The full source archive stays in the crate for provenance.
Pinned Betterleaks detectors replace first-party rules for a provider
even if the upstream coverage is narrower.
The existing importers apply Kingfisher matching, filtering, validation, access-map, and
revocation behavior to the upstream candidates.

The CLI, `get_builtin_rules(None)`, Python SDK's `Rules()`, and Node SDK's `Rules.load()`
load five medium-confidence, detection-only `kingfisher.connection-string.password.*` rules
by default. They restore connection-string and JDBC password coverage lost in 2.x. See the
[exception rationale and coverage](data/kingfisher-rules.md).

The complete bundled catalog contains 603 built-in rules (504 Betterleaks, 16 Veles, and 83
first-party `kingfisher.*` rules — including the 5 connection-string password rules and 78 AI and
developer-infrastructure provider rules bundled by default). Betterleaks `generic-api-key` is bundled at
static low confidence, with its rejection filters retained and confidence-only branch removed
during import, and `brave-search-api-key` is also lowered to static low confidence. Default minimum
medium confidence excludes low-confidence rules before native compilation,
selecting 601 built-ins. Opt in with `get_builtin_rules(Some(Confidence::Low))`, CLI
`--confidence low`, Python `Rules(confidence="low")`, or Node
`Rules.load({ confidence: 'low' })`. `generic-credential-uri` stays medium; `generic-password`
and `generic-username` remain excluded from the catalog. Generic rules are not all low confidence.

All rules use configured confidence for selection and reporting; filters cannot change it,
and there are no runtime confidence variants. Custom YAML/TOML files still load without edits.
Legacy one-string `setConfidence(...)` and `filter.setConfidence(...)` calls are inert value
passthroughs, preserving rejection expressions and credential-association helpers without
promoting or demoting findings.
The published `BetterleaksFilterOutcome::confidence` field is retained for source compatibility
and is always `None`.

`generated/provenance.json` records upstream revisions, source hashes, generated rule IDs,
generator input hashes, first-party rule origins, and artifact hashes.
`generated/upstream-sources.json.gz` maps immutable URLs to source and license files
in compressed JSON. Text uses UTF-8, binary files carry a `base64:` prefix, and
`null` records an absent upstream NOTICE. `generated/NOTICES.txt` contains
readable attribution and license text preserved in the repository.
These records document what was imported; they do not establish upstream authorship.

## Migrating to 4.0

Rules 4.0.0 adds a public `expr_semantics` field to `BetterleaksValidation`.
Rust struct literals can set `expr_semantics: BetterleaksExprSemantics::Legacy` to
preserve existing evaluator behavior. Existing Kingfisher YAML and Betterleaks TOML
rule files require no changes. Pair rules `4.0.0` with core `3.0.0` (`gix` 0.91) and
scanner `5.0.0` when sharing types across crates. See the
[dependency migration guide](../../docs/LIBRARY.md#dependency-modernization-migration).

## Dependency modernization

Version 3.2.1 retains the public rules 3.x API and loads existing Kingfisher YAML
and Betterleaks TOML without edits. The YAML implementation is now `yaml_serde`;
loading APIs still return `anyhow::Result`, and `RulesError` variants are unchanged.
Callers that explicitly downcast parser causes should use `yaml_serde::Error`
instead of `serde_yaml::Error`; concrete parser sources are implementation details.
For 3.x consumers, pair with core 2.x and scanner 4.x; see the
[dependency migration guide](../../docs/LIBRARY.md#dependency-modernization-migration).

## Migrating to 3.0

Use rules/scanner `3.0.0` together. Existing YAML/TOML rule files remain compatible;
public Rust schema fields and enum variants require source updates. See the
[3.0 migration guide](../../docs/LIBRARY.md#migrating-to-rules-and-scanner-30).
Core uses the compatible 1.0.6 patch; Python SDK 1.6.0 preserves its existing Python API.

## Migrating to 2.0

This is a **Rust source/type migration, not a rule-file migration**. Existing
Kingfisher YAML and Betterleaks TOML rule files need no changes. HTTP service
authentication (`validation.content.auth`) is optional: omitting it preserves
existing HTTP requests, candidate-token headers, body and response matchers,
without requiring OAuth2 credentials or a token exchange.

`HttpValidation` has a new public `auth: Option<Box<HttpValidationAuth>>` field.
Add `auth: None` to existing Rust struct literals, or use
`auth: Some(Box::new(HttpValidationAuth { oauth2: config }))` for service authentication.
The new `OAuth2Config` contains `OAuth2PasswordCredentials` in its `ropc` field;
all three auth types are exported by this crate.

Use `kingfisher-scanner = "2.0.0"` with rules 2.x: its public `Rule`, `RuleSyntax`
and `RulesDatabase` types/re-exports cannot be mixed with rules 1.x types. Core
uses the compatible 1.0.4 patch release; this Rust migration does not break the Python SDK API.
See the [library migration guide](../../docs/LIBRARY.md#migrating-to-rules-and-scanner-20).

## Readable rule catalogs

The generated [rules directory](generated/rules/) contains three files in the Kingfisher rule
format: [betterleaks.yml](generated/rules/betterleaks.yml),
[veles.yml](generated/rules/veles.yml), and [kingfisher.yml](generated/rules/kingfisher.yml).
They preserve all imported and first-party rules, credential helpers,
and collection-level metadata such as Betterleaks source filtering. These files ship in the
crate and are generated from the same source documents as the compressed bundle. The public
loading APIs remain unchanged.

Each file identifies its sources and links to the provenance manifest and notices.
The manifest maps each rule ID to its `generated_file`, records immutable source revisions,
and hashes all three YAML files. First-party rules and Kingfisher-authored helpers are explicitly
attributed to Kingfisher. The imported files are modified derivatives: Betterleaks sources carry MIT
licensing and Veles / OSV-SCALIBR sources carry Apache-2.0 licensing. First-party rules carry
Kingfisher's Apache-2.0 license. Retain the
[notices](generated/NOTICES.txt), [provenance](generated/provenance.json), and source archive
when redistributing the catalog.

To load all three readable catalogs without also loading the embedded catalog:

```sh
kingfisher rules check --rules-path crates/kingfisher-rules/generated/rules --load-builtins=false --no-update-check
```

Files preserve built-in rule IDs. When adapting them into private rules, assign your own IDs
and update dependency references consistently.

Do not edit `generated/rules/`; regeneration replaces its contents and removes obsolete files.
New imported rules automatically appear in the corresponding source's YAML file; no service
assignment is required. Rule definitions come from pinned upstream inputs and Kingfisher
importers and overlays, plus the [connection-string rules](data/kingfisher-rules.yml)
and the [bundled provider pack](../../custom-rules/llm-providers/).
`--check` verifies all three YAML files alongside the bundle and provenance.

From the repository workspace, maintainers run:

```sh
# Complete regenerate/check/test workflow (also rebuilds docs when uv is installed).
python3 scripts/update-rule-bundle.py
# Use --refresh for new pins/selections; --check verifies without rewriting artifacts.
```

The wrapper uses Python 3.9+ and delegates to the existing Rust importer. It does not change
pins automatically. See `docs/PUBLISHING.md` and the root `AGENTS.md` for the update checklist.
The lower-level commands remain available:

```sh
# Fetch pinned upstream sources, archive evidence, and regenerate artifacts.
cargo run --locked -p kingfisher-rule-bundle -- --refresh
# Regenerate after importer/overlay/first-party changes using only archived sources.
cargo run --locked -p kingfisher-rule-bundle
# Verify all generated artifacts without changing files or fetching sources.
cargo run --locked -p kingfisher-rule-bundle -- --check
```

A Betterleaks release is preferred. The current bundle pins v2.0.3 at
`bc75d2b1c15aa90276023ec7fd4c61ef5853af76`. The 18 selected Veles plugins yield 22 bundled rules,
including four helpers. Four other Veles plugins were retired in favor of Betterleaks live validation.
The exact `config/betterleaks.toml` SHA-256 is
`6c675adc3afd513c5a2b613d3ad6a20784a823809a2c0bc750d2c05d03c3d6de`.
Its revision and expected digest live in `tools/rule-bundle/src/main.rs`;
Veles selections and revision live in `data/veles-rules.yml`. Update the pins, run `--refresh`,
review the provenance and license changes, and commit the generated artifacts together.
The old `KINGFISHER_BETTERLEAKS_CONFIG` and `KINGFISHER_BETTERLEAKS_CONFIG_URL` build overrides
are no longer used. Custom rules remain supported through `--rules-path`.

The tool also generates `docs-site/docs/rules/builtin-rules.md`. Kingfisher-only operational
metadata lives in `data/imported-rules-capabilities.yml`. Generally useful detectors and
validation improvements must go upstream to Betterleaks. First-party inclusion in
`data/kingfisher-rules.yml` is rare and requires a specific reason for direct shipment,
provenance, tests, and a retirement condition in [data/kingfisher-rules.md](data/kingfisher-rules.md).
Convenience or an unsubmitted upstream change is not sufficient; replace temporary regression
exceptions when compatible upstream coverage is available.

Custom Betterleaks v2 TOML supports Expr validation, analysis and explicit
revocation, inheritance, path-only rules, specificity and named component captures.
Filename-only detectors are excluded from the built-in catalog; custom rules can still opt into
path-only detection. Content detectors with path restrictions remain included.
Kingfisher YAML also accepts Expr source in `Betterleaks` validation/revocation
definitions, while retaining the existing AST form. `jwt_sign` creates a complete
RS256 JWT from JSON claims and a PEM signing key. See the
[rule format guide](../../docs/RULES.md).

`BetterleaksExpr::env_input_vars()` returns sorted, deduplicated literal `env.get("NAME")`
inputs for tooling, without reading the environment or inferring mandatory branches.
Dynamic names and `env.getOrDefault` are excluded. See
[provider revocation contracts](data/revocation-sources.md) for explicit management inputs,
owner-ID mapping guards, confirmation semantics, and unsupported credential families.

The token-efficiency helper embeds an unchanged Betterleaks subset of wordfreq
data under CC-BY-SA-4.0; the Rust source keeps its existing license. The separate
[data attribution and license](data/betterleaks-words.md) accompany the package
and generated notices.

## Runnable examples

From the repository checkout:

```sh
cargo run --locked -p kingfisher-rules --example load_rules
```

The packaged [`load_rules` example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/examples/load_rules.rs) is also available
in the crate source.

To load a custom rule file instead of the embedded catalog:

```sh
cargo run --locked -p kingfisher-rules --example load_rules -- path/to/rules.toml
```

The `__scanner-internals` feature exposes implementation details used by
`kingfisher-scanner`. It is unstable, unsupported, and has no semantic-versioning
guarantee; its APIs may change in any release. Applications should use the supported
rule-loading and database APIs above.
