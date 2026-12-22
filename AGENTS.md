# AGENTS.md

Guidance for coding agents working in this repository.

## Scope

- Applies to the entire repository rooted at this file.
- If a deeper `AGENTS.md` exists, that file takes precedence for its subtree.

## Project

Kingfisher scans for exposed secrets, validates credentials, maps access and supports
explicit revocation. CLI scans validate by default. SDK detection runs offline.

**Adding a rule?** Start with the [agent prompt and examples](docs/RULES.md#ask-an-agent-to-add-a-rule)
and the [rule authoring checklist](#rule-authoring) before choosing where to edit.

## Key Paths

- `src/`: main CLI binary and application code.
- `src/cli/commands/`: CLI arguments. `src/app/` dispatches commands, including rule inspection.
- `src/rule_loader.rs`: CLI rule selectors, exclusions, confidence and dependency resolution.
- `src/scanner/`: scan orchestration, input enumeration, repository/artifact fetching, validation phase.
- `src/matcher/`: pattern matching, captures, filtering, deduplication.
- `src/reporter/`: TOON, JSON, JSONL, SARIF, BSON, HTML, and pretty output.
- `src/access_map/`: blast-radius and permission mapping.
- `crates/kingfisher-core/`: shared core types.
- `crates/kingfisher-rules/`: rule schema, rule loading, and bundled rule data.
- `crates/kingfisher-rules/build_support/`: Betterleaks TOML import and expression parsing.
- `crates/kingfisher-scanner/`: embeddable scanning API and shared validators.
- `tools/rule-bundle/`: maintainer tool that generates the embedded catalog and rule listing.
- `crates/kingfisher-python/` and `python/`: PyO3 bridge, Python SDK, tests and examples.
- `crates/kingfisher-node/`: native Node-API bridge to the shared core, rules, and scanner crates.
- `javascript/`: JavaScript/TypeScript SDK facade, declarations, tests, examples, and npm packaging.
- `tests/` and `testdata/`: integration tests and fixtures.
- `docs/` and `docs/viewer/`: source guides and report viewer. `docs-site/` includes both
  generated copies and hand-authored MkDocs pages. See [docs guidance](docs/AGENTS.md).
- `third-party/kingfisher-vectorscan/`: Vectorscan attribution and license files.

## Toolchain

- Workspace minimum Rust version is `1.99` in `Cargo.toml`; `make check-rust` enforces `>= 1.99.0` for build targets.
- Rust formatting is defined by `rustfmt.toml` (`max_width = 100`, 4 spaces, Unix newlines, reordered imports).
- Build scripts assume `bash` with `set -eu -o pipefail`.
- Windows Makefile targets expect MSYS2 with `pacman`.

## Common Commands

- Build: `cargo build`
- Release build: `cargo build --release`
- Preferred test wrapper: `make tests`
- Direct tests: `cargo test --workspace --all-targets`
- Nextest: `cargo nextest run --workspace --all-targets`
- Format: `cargo fmt --all`
- Lint: `cargo clippy --workspace --all-targets -- -D warnings`
- Clean: `make clean`

## Workflow Expectations

- Keep edits minimal, targeted, and consistent with touched code.
- Do not revert user-authored or unrelated in-progress changes.
- Prefer clear fixes over broad refactors unless requested.
- Most diagnostic messages should use `DEBUG`. Use `WARN` only for actionable problems that users need to see during normal operation; expected fallbacks and recoverable per-file extraction failures (including PDFs scanned as raw bytes) belong at `DEBUG`.
- Run the narrowest relevant tests first; run broader checks when practical.
- If a validation/build command cannot be run, state exactly what was skipped and why.
- Prefer `kingfisher scan --format toon` for agent/LLM workflows; use `pretty` only when human-interactive output is explicitly desired.
- After markdown/doc changes, verify local documentation links when practical.
- After editing mirrored guides, run `uv run docs-site/scripts/prepare-docs.py` and review the
  generated copies. Check site changes with `uv run docs-site/scripts/mkdocs.py build --strict`.

## Crate Versions And Publication

- Before finishing changes to a publishable crate, check whether its packaged contents
  differ from the same version on crates.io. Packaged tests, examples, README files,
  dependency requirements, licenses, and generated data count, even without runtime/API changes.
- Crate versions are independent of the CLI tag and Python/npm SDK versions. Bump an
  already-published crate when its package changes; do not bump every crate for a CLI
  release or bump an unpublished prepared version unnecessarily. Choose patch/minor/major
  versions according to the public API compatibility contract.
- Update dependent minimum requirements and `Cargo.lock` with each internal crate bump.
  Recheck dependent packages too: changing their published manifests can require their
  own version bumps. Regenerate rule-bundle provenance after manifest/lockfile changes;
  never hand-edit its hashes or bypass the immutable-package comparison.
- Build fresh archives with `cargo package --locked` for `kingfisher-core`,
  `kingfisher-rules`, `kingfisher-scanner`, and `kingfisher-bin`, then run the read-only
  `python3 scripts/publish-crates.py --tag v<CLI-version>` plan before declaring a release
  ready. Keep package verification enabled; `--allow-dirty` is only for local pre-commit checks.
- For a metadata-only correction after a successful binary release, commit and merge
  it into `main`, then run `make release crates` from a clean, current `main` checkout.
  Preserve the existing public tag and artifacts. Runtime changes need a new binary
  release, not a broader recovery exception. See [publishing guidance](docs/PUBLISHING.md).

## Cross-Platform Tests

- New and modified tests must work on Windows (x64 and arm64), macOS, and Linux. Review fixture setup and subprocess calls for platform assumptions even when developing on Unix.
- Build filesystem paths with `Path`/`PathBuf` and pass subprocess arguments with `Command::arg`/`args`; avoid shell interpolation, hard-coded Unix paths, and assumptions about executable suffixes or available Unix utilities.
- For Git fixture `url.<base>.insteadOf` rewrites, use an absolute local repository path. On Windows, normalize backslashes to forward slashes for Git. Avoid `file:///C:/...` URLs: MSYS2 Git can interpret them as `/C:/...` and fail to clone. See `tests/github_gists.rs` and `tests/provider_snippets.rs` for examples.
- Account for Windows file locking, path separators, and line endings in fixtures and assertions. Close file handles before deleting or replacing files. Keep platform-specific behavior narrowly scoped; do not skip otherwise portable tests on Windows to hide failures.
- Run the affected tests locally. For changes involving paths, Git, subprocesses, or filesystem behavior, also verify Windows CI on both architectures before claiming cross-platform success. Windows test commands are `make windows-test-x64` and `make windows-test-arm64` in the corresponding MSYS2 environments.
- If Windows execution is unavailable, explicitly report that Windows verification is pending; passing macOS/Linux tests is not evidence that Windows passed.

## Architecture Notes

- The CLI and SDKs load the same prepared rule bundle. Ordinary builds embed it without
  downloading rules. Keep one catalog and loader. See [bundle updates](#updating-the-bundled-catalog).
- The CLI `--rules-path` option loads additional YAML and Betterleaks TOML rules through
  the shared rules crate. It accepts files, directories, and repeated paths.
- Allocator feature flags live in root `Cargo.toml`: `use-mimalloc` default, `use-jemalloc`, and `system-alloc`.
- `crates/kingfisher-scanner/Cargo.toml` gates validators and revokers behind `validation`.
  Legacy provider feature names enable the full feature.
- Validation modules live primarily in `crates/kingfisher-scanner/src/validation/` and `src/validation.rs`.

## Binary Size, Performance, And Memory

Keep release binaries small across all six targets (`linux-x64`, `linux-arm64`, `darwin-x64`,
`darwin-arm64`, `windows-x64`, `windows-arm64`) without removing features, meaningfully regressing
scan throughput, or meaningfully expanding peak memory usage.

- **Stable Rust only:** Release builds must use the workspace stable Rust toolchain (`rust-version`
  in `Cargo.toml`). Do not require nightly `-Z build-std` or binary packers such as UPX.
- **Release profile split (`Cargo.toml`):** Keep `[profile.release]` at `opt-level = "z"`,
  `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, and `strip = "symbols"`. Pin
  `[profile.release.package.*]` `opt-level = 3` only for proven hot scan-loop crates
  (`aho-corasick`, `blake3`, `flate2`, `memchr`, `regex-automata`, `zstd`, `bzip2`, and similar
  inner loops); keep cold rule loaders, validators, revokers, and `access_map` code at `"z"`.
- **Dependency hygiene:** Prefer minimal feature sets (`default-features = false`) and avoid
  pulling duplicate or heavyweight stacks when existing crates or compact pure-Rust implementations
  suffice. Do not reintroduce AWS SDK/Smithy (`aws-config`, `aws-sdk-*`), full database or directory
  client stacks (`mongodb`, `hickory-*`, `mysql_async`, `tokio-postgres`, `ldap3`, `gcloud-auth`),
  `libsqlite3`/`rusqlite`, `lopdf`, `tree_magic_mini`/`petgraph`/`nom`, duplicate datetime crates
  (`chrono`/`time` alongside `jiff`), or duplicate TLS/ASN.1/crypto stacks. Audit dependency and
  size impact (`cargo tree`, `cargo bloat --release --crates`) before adding crates.
- **Codegen and async footprint:** Avoid oversized `async fn` state machines and redundant generic
  serde monomorphization on cold paths—share non-generic HTTP/JSON/error helpers, box large cold
  futures, keep `schemars` derives opt-in, and transcode cold YAML through `yaml_serde::Value` to
  `serde_json` instead of monomorphizing `yaml_serde` across large schemas.
- **Embedded assets and ABI-safe linker flags:** Store embedded catalogs, wordlists, and static
  assets compressed and deduplicated (such as hoisted rule filters). Keep release builds on
  `lld --icf=safe` (`safe_thunks` on macOS arm64) and pass `--remap-path-prefix` via
  `CARGO_ENCODED_RUSTFLAGS`. Strip Rust and C unwind tables on Linux/macOS while preserving
  Vectorscan C++ exceptions (`CXXFLAGS`), and always preserve Windows SEH unwind tables in both
  Rust and C objects on Windows x64/arm64.
- **Measure before finishing:** For changes that affect dependencies, build flags, allocators, or
  hot scan paths, verify stripped release binary size alongside scan throughput and memory usage.

## Validation And Revocation Policy

- Default to YAML validation (`validation:`), especially `Http` or `Grpc`; do not add Rust validation unless YAML cannot express the flow reliably.
- Check [validation types](docs/RULES.md#validation-types) against `Validation` in
  `crates/kingfisher-rules/src/rule.rs`. Typed families include `AWS`, `AzureStorage`, `Coinbase`,
  `CredentialUri`, `Ethereum`, `GCP`, `MongoDB`, `MySQL`, `Postgres`, `Jdbc` and `JWT`.
  `Betterleaks` runs Expr programs. `Assumed` and offline key checks do not prove live activity.
- Raw validators use `validation: { type: Raw, content: <name> }` and are implemented in `crates/kingfisher-scanner/src/validation/raw.rs` for provider-specific exceptions.
- If Rust validation is unavoidable, prefer a raw validator before introducing a new typed validator.
- Do not convert existing typed validators to `Raw` for consistency alone.
- For rules with validation, add `revocation:` when the third-party API safely supports revocation.

## Rule Authoring

Read [docs/RULES.md](docs/RULES.md) and the [rule and provenance guidance](crates/kingfisher-rules/AGENTS.md)
for custom rules, built-in detectors and schema changes. Check coverage with
`kingfisher rules list --format json --no-update-check`.

| Request | Action |
| --- | --- |
| Add a custom detector | Create a dedicated pack such as `custom-rules/<org>/` or use the requested private location. Keep it separate from `data/`, `generated/` and the bundled `custom-rules/llm-providers/`. No bundle generation is needed. |
| Add general built-in coverage or validation | Contribute Betterleaks TOML upstream first. Follow the [catalog workflow](#updating-the-bundled-catalog) once it lands. |
| Change an imported rule's operational capabilities | Read [data/AGENTS.md](crates/kingfisher-rules/data/AGENTS.md) and its [overlay reference](crates/kingfisher-rules/data/imported-rules-capabilities.md). |

1. Confirm the format, context, length and alphabet from a specification or synthetic fixtures.
   Record sources and distinguish heuristics from provider guarantees. Never commit live keys.
2. Use Kingfisher YAML (`.yml`/`.yaml`) or Betterleaks TOML (`.toml`) for shared or private rules.
   Use organization-specific IDs. YAML IDs are literal, TOML IDs gain `custom.` automatically.
3. Match bounded context in both Vectorscan and Rust regex. Avoid lookaround and backreferences.
   Put the secret in one unnamed capture for `{{ TOKEN }}` and use `(?:...)` for structure.
   Use entropy, character requirements or checksums where justified.
4. Use hidden helpers and bounded `depends_on_rule` or `components` for multi-part credentials.
   Add synthetic positives and near misses. Keep TOML cases in separate fixtures.
5. [Test offline](#rule-verification). Report files, loaded IDs, exact synthetic capture, expected
   exclusions, test results and a command to use the pack. Separate live checks from detection.

### Backward compatibility

- Existing Kingfisher YAML and Betterleaks TOML rules must continue to load and work without edits.
- New rule capabilities must be additive and opt-in; do not change legacy primary validation or
  revocation behavior, require new fields, or silently widen credential destinations.
- Fallback environments require `--fallbacks` on the CLI (or explicit SDK opt-in).
  `reuse_primary_validation_logic` and `reuse_primary_revocation_logic` default to false. Each reuse mode replaces
  only its own URL(s); validation reuse never implies revocation reuse. Revocation executes only
  the selected environment's action, never mutation failover. Add legacy-rule regression tests.
  Reuse means request/action logic only, not inheritance of the primary target URL(s).
- CLI `revoke --fallbacks` must validate and retain selection internally before any mutation;
  never trust caller-supplied `VALIDATION_*` endpoint state. Without the flag, preserve direct-primary
  behavior without new validation requests. SDK result-based revocation reuses its original snapshot.

### First-party exceptions

Generally useful detectors and validation improvements must go upstream to Betterleaks. Direct
first-party inclusion must be rare and have a specific documented reason that requires shipping
in Kingfisher itself; convenience or an unsubmitted upstream change is not sufficient. Record
the exception, source/license provenance, tests, and retirement condition in
`crates/kingfisher-rules/data/kingfisher-rules.md`. When the pinned Betterleaks catalog adds a
provider-specific detector for a first-party provider, ship only its Betterleaks rules even
if they cover fewer formats or have less capable validation. Retire the first-party rules
and their helpers, and document coverage and validation changes. Generic detectors do not
replace focused first-party exceptions. First-party rules use the same bundle generation,
provenance, notices, and verification pipeline as imported rules.

## Rule Pipeline

- The default catalog is prepared by `kingfisher-rule-bundle`, then embedded in the binary.
  Exact upstream sources, provenance, and notices are archived under the rules crate's
  `generated/` directory. First-party exception sources and rationale are also hashed and
  attributed in this pipeline. Run the tool without flags after importer, overlay, or first-party
  source changes. `--check` verifies reproducibility without fetching rule sources. Cargo may need dependencies.
- Do not import filename-only/path-only detectors into the built-in catalog. Built-ins must
  detect content, not merely a filename; omit metadata-only rules during import rather than
  disabling them at runtime. Keep content detectors with path restrictions and explicit custom
  YAML/TOML filename-only rules supported.
- A rule's regex produces candidate matches. The selected capture becomes the reported secret; entropy, pattern requirements, and filters remove candidates before reporting.
- Components attach nearby supporting values to a primary rule. They can be required or optional and are made available to validation as named variables.
- Validation checks credentials live through Betterleaks expressions, Kingfisher YAML HTTP/gRPC definitions, or Kingfisher's typed/raw validator families. A successful response is not proof unless the provider-specific matcher or expression makes it so.
- Revocation, access-map metadata, and narrow false-positive filters are operational capabilities kept separate from the Betterleaks detection catalog. Review and renew `filter_override` entries in `crates/kingfisher-rules/data/imported-rules-capabilities.yml` whenever new rules are added or the Betterleaks import is updated.

## Rule Verification

Use the checkout's CLI when available. For a custom pack, set `RULES_PATH` to the rule file
or directory and `FIXTURE_PATH` to a separate synthetic input. For YAML with examples, add
`--warnings-as-errors` to `rules check`. TOML has no inline examples and warns by design.

```sh
kingfisher rules check --rules-path "$RULES_PATH" --load-builtins=false --no-update-check
kingfisher scan "$FIXTURE_PATH" --rules-path "$RULES_PATH" --load-builtins=false \
  --no-validate --format toon --no-update-check
```

Expect exit `200` for a positive fixture and `0` for a clean one. Inspect the selected
capture and helper behavior. Repeat with built-ins enabled to check overlap. Use `--redact`
for sensitive input. Only exercise live workflows with explicit authorization and disposable
credentials. Test validator changes against a local mock first.

For importer or catalog changes use the workflow below. Run `cargo test -p kingfisher-rules`
for focused checks and `cargo test --workspace --all-targets` when practical.

## Updating The Bundled Catalog

1. For Betterleaks, pin a reviewed release's full commit. If a shipped detector needs a
   later commit, document why and record its digest. Never use `main` or another floating
   ref for either upstream. Update
   `BETTERLEAKS_REVISION` and `BETTERLEAKS_SHA256` in `tools/rule-bundle/src/main.rs`.
   Calculate the digest from the exact `config/betterleaks.toml` bytes at that commit.
2. For new Veles coverage, update `crates/kingfisher-rules/data/veles-rules.yml` with a full
   commit and selected plugin IDs. Add an explicit adapter and tests in
   `build_support/veles.rs` if the detector family is not supported already.
3. Update operational overlays and focused importer/runtime tests as needed. Review and renew
   `filter_override` entries in `crates/kingfisher-rules/data/imported-rules-capabilities.yml`
   whenever new rules are added or the pinned Betterleaks import is updated: retire overrides
   that upstream Betterleaks now covers, update overrides affected by upstream regex/capture/filter
   changes, and check newly added rules for narrow false-positive exclusions. A rare direct
   first-party exception also requires the reason, provenance, and retirement condition in
   `crates/kingfisher-rules/data/kingfisher-rules.md`; follow the rule-authoring policy above. Run
   `cargo fmt --all` before generating; formatting changes provenance input hashes.
4. Run `python3 scripts/update-rule-bundle.py --refresh` for upstream/pin/selection changes.
   For importer/overlay/first-party-only changes, run it without flags to use archived sources.
   The wrapper checks formatting, regenerates, verifies, runs tests and builds the site with
   `uv` when installed. If an adapter needs more upstream files, use `--refresh` even when the
   upstream commit has not changed.
5. Review added/removed rule IDs, source and license changes, capability changes, and the
   generated rule listing. Update documented rule counts and release-dependent assertions
   when the catalog changes. Do not hide stale IDs or failed tests by deleting checks.
   Verify Vectorscan compilation health (`cargo test -p kingfisher-rules proactive_gates`) and
   compare release cold rule-cache compilation time, `.vscdb` size (default and
   `--confidence low` with a fresh `KF_RULE_CACHE_DIR`), and warm scan throughput so new upstream
   regex templates do not regress compile time or scan speed or introduce `ApproximateGate`
   retries or default-confidence `ReplayGate` fallbacks; see
   [Vectorscan compilation guidance](crates/kingfisher-rules/AGENTS.md#vectorscan-compilation-budget-and-proactive-gating).
6. Commit inputs, `crates/kingfisher-rules/generated/`, generated crate licenses, and
   `docs-site/docs/rules/builtin-rules.md` together. Never hand-edit the bundle or its hashes.
   Run `python3 scripts/update-rule-bundle.py --check` after the final edits.

The provenance manifest also hashes root `Cargo.toml`, `Cargo.lock` and `LICENSE`, along with
the provider pack's YAML and `PROVENANCE.md`. Use `python3 scripts/update-rule-bundle.py --check-hashes`
for a quick integrity check. It does not replace full verification.
Regenerate after changes to these files, even when no detector changed. A normal `cargo build`
does not regenerate the catalog. See [publishing guidance](docs/PUBLISHING.md) for details.

## Common Tasks

- Add a CLI command: implement under `src/cli/commands/` and register it in CLI wiring.
- Add a validator: prefer YAML first; if Rust is required, use `raw.rs` and the narrowest feature/dependency wiring.
- Update Betterleaks import behavior in `crates/kingfisher-rules/build_support/`; keep imported
  detectors and rare first-party exceptions in the same generated bundle, without a second
  catalog or runtime loader.

## Docs Pointers

- Usage: `docs/USAGE.md`, `docs/ADVANCED.md`, `docs/INTEGRATIONS.md`
- Rules: `docs/RULES.md`
- Architecture: `docs/ARCHITECTURE.md`, `docs/BLAST_RADIUS.md`
- Deployment/install: `docs/INSTALLATION.md`, `docs/DEPLOYMENT.md`, `docs/PYPI.md`, [Node SDK guide](docs/JAVASCRIPT.md)
- Rust embedding: [library guide](docs/LIBRARY.md), [runnable examples](crates/kingfisher-scanner/examples) (`kingfisher-scanner`; validation and revocation via `validation`)
- Python embedding: [SDK guide](docs/PYPI.md), [runnable examples](python/examples) (install `kingfisher-secret-scanner`, import `kingfisher_sdk`)
- JavaScript/TypeScript embedding: [Node SDK guide](docs/JAVASCRIPT.md), [runnable examples](javascript/examples) (`kingfisher-secret-scanner` on npm, with the independent stable **1.1.4** release prepared in this checkout)
- Python SDK development: read [SDK contributor guidance](python/AGENTS.md) when changing Python-facing behavior, including changes implemented in shared Rust crates; [native binding guidance](crates/kingfisher-python/AGENTS.md) applies to the PyO3 bridge.
- Node SDK development: read [SDK contributor guidance](javascript/AGENTS.md) when changing Node-facing behavior, including changes implemented in shared Rust crates or the [Node-API bridge](crates/kingfisher-node).
