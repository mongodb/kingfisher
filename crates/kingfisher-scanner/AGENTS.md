# AGENTS.md

Guidance for working in `crates/kingfisher-scanner/`.

Follow the [repository guidance](../../AGENTS.md). Changes to this shared engine
can affect the CLI, [Python SDK](../../python/AGENTS.md) and
[Node SDK](../../javascript/AGENTS.md). Check each affected interface.

## Design Expectations

- Keep the public API centered on `Scanner`, `ScannerConfig`, `Finding`, `ScannerPool`,
  and offline `redact::{Redactor, StreamOptions}`.
- Prefer small, composable changes over broad API reshaping.
- Avoid pulling binary-crate concerns into this crate unless they are truly reusable.
- Re-export shared types from `kingfisher-core` and `kingfisher-rules` only when it materially improves embedding ergonomics.

## Feature Flags

- Keep default detection offline with no optional features enabled.
- Gate validators and revokers behind `validation`. Legacy provider feature
  names enable the entire feature. Preserve explicit provider operations.
- Use `context` for CLI detection policies, `git` for local Git enumeration,
  `archives` for archive expansion and `extraction` for SQLite, bytecode, `.hprof`
  and PDF support. The latter also enables `archives`. Keep `__cli-internals` private
  to CLI integration. Check [Cargo.toml](Cargo.toml) for feature dependencies.

## API Stability

- Preserve unmodified legacy YAML/TOML rule loading and primary validation/revocation behavior.
  New fallback endpoints require explicit execution opt-in in every CLI/SDK path. Unused
  fallbacks must not trigger requests, DNS lookups, or input requirements for primary validation.
  Validation and revocation reuse are separate booleans, both defaulting to false; reuse
  replaces only explicit URL(s). `--fallbacks` enables CLI environments, never automatic
  revocation or mutation failover. Result-based revocation retains the validated selection.
  CLI fallback revocation validates first; do not add implicit revalidation to SDK result-based
  revocation or change legacy direct-primary CLI behavior.

- Keep findings grouped with their own input and `ScanContext`. Preserve hidden
  component helpers until validation finishes. Redact credentials for reporting.
- Follow the [rule guide](../../docs/RULES.md) for rule and validator changes.
  Check the [public API contract](../../docs/LIBRARY.md#api-stability) before
  changing exports, defaults, serialization or features. Keep the
  [crate README](README.md), examples and library guide aligned.

## Performance

- Preserve the crate's focus on efficient multi-pattern scanning.
- Be cautious with allocations, duplicate conversions, and cross-thread contention in hot paths.
- Keep scanner-pool and primitive changes benchmark-minded, even when benchmarks are not run in the current task.
- Keep `redact::Redactor` strictly offline, streaming line-by-line by default with bounded
  parallel workers (`StreamOptions::jobs`), exact output ordering, immediate live-pipe
  flushing, bounded per-worker `RuleScratch` caches, and strict line-isolated confirmation
  when batch-prefiltering dense chunks via `Gate::scan_regions_into`.

## Validation

- Run the narrowest relevant tests first for scanner changes (for example
  `cargo test -p kingfisher-scanner --test redact` for offline redaction changes).
- The README doubles as crate-level rustdoc. Run
  `cargo test --locked -p kingfisher-scanner --doc` and add
  `--features context,validation` for the optional examples.
- If public API behavior changes, prefer adding or updating focused tests in this crate or the external-consumer integration coverage.
