---
title: "Rust Library Crates"
description: "Embed secret detection, live validation, and explicit revocation in Rust applications using Kingfisher's reusable library crates."
---

# Kingfisher Library Crates

For in-process Python detection, validation and revocation, see the [Python SDK](../reference/python-bindings.md).
For native JavaScript/TypeScript and VS Code embedding, see the [Node SDK](../reference/javascript-bindings.md).

The prepared library releases are **kingfisher-core 3.0.1**,
**kingfisher-rules 5.0.1**, and **kingfisher-scanner 6.0.1**.
They require Rust **1.99** or newer and are versioned independently of the
`kingfisher-bin` CLI (**2.25.0** in this checkout). See [publishing](https://github.com/mongodb/kingfisher/blob/main/docs/PUBLISHING.md) and the
[dependency modernization migration](#dependency-modernization-migration).

## Crate Overview

| Crate | Use it for |
| ----- | ---------- |
| `kingfisher-core` | Content buffers (`Blob`), identifiers, locations, provenance, entropy, `ValidationOutcome` |
| `kingfisher-rules` | Custom rule loading, embedded catalog, `RuleSyntax`, compiled `RulesDatabase` |
| `kingfisher-scanner` | Synchronous `Scanner`, `ScannerConfig`, owned `Finding` results, optional validators |

The scanner re-exports `Blob`, `Rule`, `RuleSyntax`, `RulesDatabase`, and
`get_builtin_rules` for common embedding tasks. Depend on the other crates directly
when you need their additional APIs. None of the three depends on `kingfisher-bin`.
Use `Validator` from `kingfisher-scanner` for live checks and `Revoker` for explicit,
rule-driven revocation. Both are available with `validation`.

Custom rules also share [ECDH/ECDSA, AES-GCM, KDF and Ed25519 helpers](../rules/overview.md#cryptographic-authentication)
across Liquid and Betterleaks expressions. Load the
[complete authentication scaffold](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/rules/cryptographic-auth.yml)
like any custom rule and execute it through the scanner's `Validator`; no
SDK-specific cryptography API is needed. The scaffold's `.invalid` destination
and published test keys must be replaced with a reviewed provider protocol before
live validation. Loading/compiling/scanning remains offline; input preparation
parses crypto templates without executing them and reports only unambiguous
external requirements. Runtime crypto failures remain unavailable, not evidence
of inactive credentials. Existing YAML/TOML rules and legacy header omission are
unchanged.

The `kingfisher-bin` package also exports the full application library as
`kingfisher`. Its existing module paths remain available for consumers that need
CLI orchestration or provider integrations. Prefer the focused crates above for
new embedding work. CLI configuration merging, configuration generation, and
rule commands are private binary modules, rather than additional public APIs.
Public fallible scanner, rule-compilation, validator-builder, and revocation
methods document their error conditions in rustdoc.

The application library retains `jira::download_issues_to_dir` and
`confluence::download_pages_to_dir` for existing callers. To include attachments,
project walks or version history, use `jira::download_issues_to_dir_with_options`
with `JiraFetchOptions` or `confluence::download_pages_to_dir_with_options` with
`ConfluenceFetchOptions`. Each accepts an optional query. Passing `Some("")`
still performs a search, while `None` skips the query.

For lower-level matching, `kingfisher_scanner::primitives::CandidateMatchIndex::new_in_range`
indexes a byte range while retaining offsets relative to the complete input. Confirmation
windows outside that range use the original regex search, allowing segment-sized indexes
without limiting match length. `CandidateMatchCache::get_or_insert_with` defers index construction
until repeated endpoints justify the work; consider each distinct endpoint once, before widening
its confirmation window. These existing low-level embedding APIs retain their signatures
and original confirmation enum. The CLI's additional indexes and opaque optimized iterator
are exposed only through `__cli-internals`, an unsupported feature whose API may change
without notice. The rule crate's `__scanner-internals` feature is likewise an unsupported
implementation detail enabled by the scanner crate.

All scanners use configured rule confidence for selection and reporting, with no dynamic
upgrades, demotions, or runtime confidence variants. Existing custom YAML/TOML files still load;
legacy one-string-argument `setConfidence(...)` and `filter.setConfidence(...)` calls are inert
string passthroughs. Rejection predicates and association helpers remain active. The public
`BetterleaksFilterOutcome::confidence` compatibility field is always `None`.

The built-in catalog includes `betterleaks.generic-api-key` at static low confidence.
`get_builtin_rules(None)` defaults to medium and excludes it before native regex compilation,
just like the default CLI, Python, and Node loaders. Use
`get_builtin_rules(Some(Confidence::Low))` to include it. Direct `RulesDatabase` callers control
their own supplied rule sets; the scanner adds no confidence threshold.
`betterleaks.generic-credential-uri` stays medium; `generic-password` and `generic-username`
remain excluded from the catalog.

## Quick Start

Add the scanner crate to your application's `Cargo.toml`:

```toml
[dependencies]
kingfisher-scanner = "6.0.1"
anyhow = "1"
```

```rust
use std::sync::Arc;
use kingfisher_scanner::{get_builtin_rules, RulesDatabase, Scanner};

fn main() -> anyhow::Result<()> {
    let database = RulesDatabase::from_rule_collection(get_builtin_rules(None)?)?;
    let scanner = Scanner::new(Arc::new(database));
    let findings = scanner.scan_bytes(b"ordinary application configuration")?;
    for finding in findings.into_iter().filter(|finding| finding.rule().visible()) {
        // Avoid logging the secret or capture values.
        println!("{} at line {}", finding.rule_id, finding.line());
    }
    Ok(())
}
```

The quick starts in each crate README are also its rustdoc documentation, and Cargo
executes their Rust examples as doctests. This keeps the advertised entry points
checked against the implementation.

## Runnable Examples

Each publishable package includes runnable source examples. Run these from the repository:

| Package | Example | Command |
| ------- | ------- | ------- |
| `kingfisher-core` | [Borrow a blob and resolve locations](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-core/examples/blob_locations.rs) | `cargo run -p kingfisher-core --example blob_locations` |
| `kingfisher-rules` | [Load and compile rules](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/examples/load_rules.rs) | `cargo run -p kingfisher-rules --example load_rules` |
| `kingfisher-scanner` | [Inspect rules, regexes and configured actions](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/inspect_rules.rs) | `cargo run -p kingfisher-scanner --example inspect_rules -- --with-revocation` |
| `kingfisher-scanner` | [Scan, redact, and share across threads](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/scan_content.rs) | `cargo run -p kingfisher-scanner --example scan_content` |
| `kingfisher-scanner` | [CLI-compatible detection with explicit limits](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/detection_policy.rs) | `cargo run -p kingfisher-scanner --features context --example detection_policy` |
| `kingfisher-scanner` | [Read-only Git scopes and provenance](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/git_inputs.rs) | `cargo run -p kingfisher-scanner --features git --example git_inputs -- path/to/repo` |
| `kingfisher-scanner` | [Explicit local validation](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/local_validation.rs) | `cargo run -p kingfisher-scanner --example local_validation --features validation` |
| `kingfisher-scanner` | [Scan file batches to JSON Lines](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/scan_files.rs) | `cargo run -p kingfisher-scanner --example scan_files -- Cargo.toml README.md` |
| `kingfisher-scanner` | [Scan with private YAML/TOML rules](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/scan_custom_rules.rs) | `cargo run -p kingfisher-scanner --example scan_custom_rules -- javascript/examples/fixtures/acme-token.yml javascript/examples/fixtures/project/config.env` |
| `kingfisher-scanner` | [Extract and scan PDF pages](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/pdf.rs) | `cargo run -p kingfisher-scanner --features extraction --example pdf -- path/to/document.pdf` |
| `kingfisher-scanner` | [Bound scanning work in Tokio](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/scan_async.rs) | `cargo run -p kingfisher-scanner --example scan_async` |
| `kingfisher-scanner` | [Validate a file with built-in rules](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/validate_file.rs) | `cargo run -p kingfisher-scanner --example validate_file --features validation -- path/to/config.env` |
| `kingfisher-scanner` | [Scan and validate via YAML HTTP](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/http_validation.rs) | `cargo run -p kingfisher-scanner --example http_validation --features validation` |
| `kingfisher-bin` | [Embed the full application's library](https://github.com/mongodb/kingfisher/blob/main/examples/embedded_application.rs) | `cargo run -p kingfisher-bin --example embedded_application` |

The `load_rules` example accepts a custom TOML/YAML path after `--`. The
`scan_content` example accepts a file path after `--` to use the built-in catalog;
with no arguments it scans synthetic tokens, redacts output, and makes no network
requests. `scan_files` and `scan_custom_rules` require the paths shown above.
CI exercises these examples, including both custom rule formats and HTTP outcome
classification. They are included in the published crate archives. The HTTP example
starts its own loopback mock; it makes no external provider requests.
`validate_file` can send detected credentials to providers. Use it only for
authorized inputs. The `validation` feature enables all validator families.

To install the latest published CLI from crates.io, run

```sh
cargo install --locked kingfisher-bin
kingfisher scan path/to/project --no-validate --redact --format json --no-update-check
```

For the `kingfisher-bin` library example in your own application, use
`kingfisher = { package = "kingfisher-bin", version = "2.25.0" }` and `anyhow = "1"`.
The focused library examples use the crate versions listed above;
`kingfisher-rules` and `kingfisher-scanner` examples also use `anyhow = "1"`.

## Integration Recipes for Rust Projects and LLM Agents

Start with a complete example above and copy it into `src/main.rs` in a small Rust
application. These are public-API consumers; no CLI process or private Kingfisher
module is required. Choose dependencies from this table in addition to
`kingfisher-scanner = "6.0.1"` and `anyhow = "1"`:

| Recipe | Additional dependencies / features |
| ------ | ---------------------------------- |
| `scan_content` | None |
| `detection_policy` | Scanner feature `context` and `base64 = "0.23"` |
| `pdf` | Scanner feature `extraction` |
| `inspect_rules` | `serde_json = "1"`; `kingfisher-rules = "5.0.1"` for loading custom YAML/TOML |
| `scan_files` | `serde_json = "1"` |
| `scan_custom_rules` | `kingfisher-rules = "5.0.1"` |
| `scan_async` | `tokio = { version = "1.53", features = ["macros", "rt", "sync"] }` |
| `local_validation` | Scanner feature `validation`; `kingfisher-rules = "5.0.1"` |
| `http_validation` | Complete manifest below; also copy `fixtures/acme-http.yml` and `support/mod.rs` into `src/fixtures/` and `src/support/` |
| `validate_file` | Scanner feature `validation`; `serde_json = "1"`; `tokio = { version = "1.53", features = ["macros", "rt"] }` |
| `git_inputs` | Scanner feature `git` |

The examples use the published crate versions. For local development, replace each
Kingfisher dependency version with a `path` to the corresponding crate in a local
checkout, preserving its features. Use Rust 1.99+ and the native build prerequisites
in [Build and Deployment](#build-and-deployment).

### Inspect catalog rules and validation/revocation definitions

Use the [inspect_rules example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/inspect_rules.rs)
for offline catalog discovery or an exact rule's complete loaded definition.
It requires no `validation` feature:

```sh
cargo run --locked \
  -p kingfisher-scanner \
  --example inspect_rules \
  -- \
  --with-validation \
  --with-revocation
cargo run --locked -p kingfisher-scanner --example inspect_rules -- betterleaks.aws-access-token
cargo run --locked \
  -p kingfisher-scanner \
  --example inspect_rules \
  -- betterleaks.aws-access-token \
  --field pattern \
  --field validation \
  --field revocation
cargo run --locked \
  -p kingfisher-scanner \
  --example inspect_rules \
  -- \
  --rules-path company.yml \
  --no-builtins
```

The example loads all confidence levels and lists ID, name, visibility and
configured action support. Use `--id-prefix` or capability flags for catalog
filters, an exact ID for details, and repeated `--field` to select detail sections.
The code comments show where to add predicates for confidence, entropy,
visibility, dependencies or pattern requirements.

For your own application, use these public APIs:

| API | Inspection data |
| --- | --- |
| `database.rules()` | Loaded `Arc<Rule>` entries; iterate or find by exact `rule.id()` |
| `rule.syntax()` | Full serializable definition, including pattern, path, confidence, entropy, filters, capture selection, dependencies, examples and references |
| `database.anchored_regexes()[index].as_str()` | Already-compiled Rust confirmation pattern with comments removed; index matches `database.rules()` |
| `rule.syntax().validation` | Configured validation type and content, or `None` |
| `rule.syntax().revocation` | Configured revocation type and content, or `None` |

For inspection, serialize `rule.syntax().redacted_for_inspection()` with
`serde_json::to_string_pretty`. This copy masks literal OAuth2 usernames, passwords
and client secrets across the primary and fallback environments. Other literals
can still be sensitive. Serializing `rule.syntax()` directly preserves all values.
HTTP/gRPC configurations expose requests and response matchers; Betterleaks
validation exposes a portable expression tree, components and operational
capabilities. Original expression text may be absent in release builds. Typed/raw
validators identify Rust dispatch handlers; their implementation source is not
serialized. Absent configurations become JSON `null`.

The historical `anchored_regexes()` accessor returns original search patterns,
without the internal endpoint wrapper. A regex match alone is a candidate:
reported findings still pass capture selection, entropy, filters and dependency
requirements. Inspection makes no validation/revocation requests, and configured
actions alone do not establish successful validation or revocation.

### Rule requirements and precise component context

Both raw and Base64 detection enforce `pattern_requirements`: character minimums,
custom special characters, ignored substrings and Liquid checksums. The shared
`luhn_valid` and `iban_valid` filters return booleans for offline checksum templates;
see [rule semantics and examples](../rules/overview.md#character-requirements).

For full-match dependency windows and candidate ranking, retain the context
with each input's findings. This function requires the `validation` feature
and can send credentials to providers when called.

```rust
use kingfisher_scanner::{Blob, Scanner, ValidatedFinding, Validator};

async fn check_config(
    scanner: &Scanner,
    validator: &Validator,
    data: &[u8],
) -> anyhow::Result<Vec<ValidatedFinding>> {
    let blob = Blob::from_borrowed(data);
    let output = scanner.scan_blob_with_context(&blob, "config.env")?;
    let check = validator.clone().with_scan_context(output.context);
    Ok(check.validate_findings(output.findings).await)
}
```

Context retains spans, assignment families and scope identifiers, not input bytes or
secret values. Without detection options, context scans use full-match component
windows isolated to raw input or each decoded buffer: sibling Base64 values cannot
satisfy one another's required components. Explicit `DetectionOptions` still honor
`cli_match_semantics` even when context is collected; retaining metadata does not
override that policy. Finding fields and serialization remain unchanged. Existing
vector-only scan/validation methods remain available and use their historical
finding-location windows. Python and Node retain and pass the context automatically.
See the runnable [HTTP example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/http_validation.rs).

With `validation` enabled, typed credential-URI rules also use the CLI's offline
syntax checks before reporting. `Validator` honors explicit `verify_candidates`
opt-ins using shared fixed-origin eligibility, ranked combinations, a 16-attempt
budget, four concurrent searches and the shorter of 30 seconds or its timeout.
Zero timeout disables the deadline. Unsupported or endpoint dependencies remain
ambiguous. An unsuccessful search cannot establish inactivity.

Within one batch, identical rules and resolved inputs share completed checks,
including inconclusive results. A later occurrence with a larger remaining time
budget can retry a deadline failure once. Cancellation discards unfinished work.
Each occurrence still gets its own result, and a new batch checks again.

### Scan strings, uploads, and application configuration

Use `scan_content` for the smallest integration. Compile the rules once at startup
and retain an `Arc<Scanner>` in application state. Pass bytes from configuration,
uploads, or generated source to `scan_bytes`; use `scan_blob_at_path` when a logical
filename matters to rule filters. Decide whether your product blocks on any
visible finding or only flags it for review. An empty successful scan means no
matches under the selected rules, not proof that the input contains no secrets.

### Bound a scan or cancel it from another thread

Use `scan_bytes_with_control`, `scan_file_with_control`, or
`scan_blob_at_path_with_control` to apply a per-call `ScanControl`:

```rust
use std::time::Duration;
use kingfisher_scanner::{CancellationToken, ScanControl};

let cancellation = CancellationToken::default();
let control = ScanControl::default()
    .with_timeout(Duration::from_secs(2))?
    .with_cancellation(cancellation.clone());
let findings = scanner.scan_bytes_with_control(content, &control)?;
```

Another thread can call `cancellation.cancel()`. Cancellation is permanent for
that token. An interrupted call returns an error containing `ScanAborted::TimedOut`
or `ScanAborted::Cancelled`; it does not return partial results or update the dedup
cache. Existing methods remain unlimited. Deadlines are cooperative: checks run
between matching/filtering operations, in Vectorscan callbacks, and during Base64
enumeration. File reads, decoding, rule compilation and individual native operations
cannot be preempted. Use a separate process if your service needs a hard execution
limit. A deadline starts when the control is constructed and covers the entire call.

### Scan files in a build tool or CI gate

`scan_files` accepts paths as OS strings, preserves each file's source path, and
emits one JSON object per visible finding. Identical credentials in separate files
remain separately reportable because cross-call deduplication is off. Select files
using your application's existing traversal or Git integration; the scanner itself
does not traverse a repository. The example returns errors for unreadable files and
reports findings without failing the process. For an enforcing gate, track whether
any findings were returned and choose a separate nonzero exit code for detections.

The report deliberately includes only path, rule ID, location, and validation state.
Avoid serializing entire `Finding` objects into logs or API responses.

### Add private detectors without rebuilding Kingfisher

`scan_custom_rules` loads only the supplied file or directory, across all confidence
levels. The command in [Runnable Examples](#runnable-examples) uses the Node SDK's
[YAML fixture](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/fixtures/acme-token.yml) and
[synthetic input](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/fixtures/project/config.env) to demonstrate
the shared format. Expect `acme.example-token at 2:11` (line 2, byte column 11).
Substitute your own rule path and input file to test a detector offline.
YAML IDs stay unchanged and Betterleaks TOML IDs gain a `custom.` prefix.
See [rule authoring](../rules/overview.md) for patterns, negative samples and components.

### Add scanning to an async request handler or ingestion worker

`scan_async` compiles on a blocking worker, shares the resulting scanner, moves
owned input into `spawn_blocking`, and holds a semaphore permit until scanning
finishes. Both task failures and scan failures propagate with `await??`. Retain the
scanner and semaphore in your service state instead of rebuilding them per request.
The example processes two small inputs; for an unbounded stream, also drain completed
results incrementally and enforce input-size limits. Cancelling the async caller
does not stop an already-running blocking scan.

### Scan and validate HTTP credentials end to end

Copy [http_validation.rs](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/http_validation.rs)
to `src/main.rs`, [support/mod.rs](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/support/mod.rs)
to `src/support/mod.rs`, and [acme-http.yml](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/fixtures/acme-http.yml)
to `src/fixtures/acme-http.yml`. Use this `Cargo.toml`.

```toml
[package]
name = "secret-check"
version = "0.1.0"
edition = "2024"
rust-version = "1.99"

[dependencies]
anyhow = "1"
kingfisher-scanner = { version = "6.0.1", features = ["validation"] }
kingfisher-rules = "5.0.1"
serde_json = "1"
tokio = { version = "1.53", features = ["macros", "rt", "net", "io-util", "time"] }
```

Run `cargo run`. The four output rows have outcomes `verified_active`,
`verified_inactive`, `unavailable`, and `unavailable`. The mock checks that the
synthetic token reached its Authorization header. A 200 response with unrelated
content does not count as active; a rate limit does not count as inactive.

The example loads a YAML rule, scans, and passes the full result set to
`Validator::validate_findings`. The validator binds captures and supporting
credentials, renders templates with Kingfisher's filters, dispatches the rule's
validator family, and returns `ValidatedFinding` values. Each contains the original
finding, a `ValidationOutcome`, an optional credential-free `ValidationReason`, and
an optional HTTP status. Call `into_redacted()` after validation, then emit the
metadata your application needs. Redacting before validation yields `Skipped` with
`RedactedInput` rather than sending `[REDACTED]` to a provider.

For your own service, replace the mock and synthetic detector with the built-in
catalog or your private rules. The [validate_file example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/validate_file.rs)
shows a complete application using the built-ins. Provider requests happen only
when you call the validator; scanning alone remains network-free.

For source-aware Betterleaks expressions, pass a `BTreeMap<String, String>` to
`Scanner::scan_blob_with_attributes` (or its `_and_control` counterpart). The map
can include `path`, `git.sha`, `git.author_name`, and other source metadata.
Prefilters and finding filters see these attributes for raw, decoded, and path-only
findings. Deduplication includes the supplied metadata. Existing path-based scan
methods supply the path and retain their behavior.

Custom Betterleaks v2 rules can supply Expr `validate`, `analyze`, and `revoke`
programs. After validation, call `validator.analyze_validated(&result).await?`
explicitly to evaluate `analyze` against the exact credential and its private
validation evidence. Ordinary validation does not execute analysis or revocation.
Analysis returns normalized public JSON; `into_redacted()` discards the private
handoff. HTTP validation uses the primary only by default. Explicitly opt in with
`Validator::builder().http_fallbacks(true).build()?` (or
`ValidationEngine::http_fallbacks(true)`) to try up to two configured fallbacks.
`reuse_primary_validation_logic: true` reuses the primary HTTP logic with only its
URL replaced; false/omitted requires a complete independent HTTP validation.
`reuse_primary_revocation_logic` also defaults to false. True reuses primary HTTP revocation
with `revocation_url`, or its multi-step program with one `revocation_urls` entry per
step. `Revoker::revoke_validated` retains the accepted environment and uses only its
resolved action, never failing over mutations to another environment. Validation
reuse does not imply revocation reuse; primary target URL(s) are not inherited.
Existing YAML/TOML rules require no edits. See the [rule guide](../rules/overview.md#ordered-http-fallback-endpoints)
and [runnable fallback example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/http_fallbacks.rs).

The CLI's `revoke --fallbacks` validates to select an environment in the same process
before mutation. SDK `Revoker::revoke_validated` intentionally reuses the supplied
snapshot without another validation request. Low-level embedders can inspect action
inputs offline with `validation::inspect_revocation`; inspection does not establish
an accepted endpoint or authorize mutation.
Direct `Revoker::revoke` calls use only primary revocation and reject reserved
`VALIDATION_*` endpoint-selection variables. Use `revoke_validated` for fallbacks.

SMTP credential URIs use `CredentialUri`; separate fields can use
[custom SMTP rules](../rules/overview.md#smtp-authentication) with `Raw` content `smtp`.
Both paths require TLS and authenticate without sending email. Keep invisible
host, username, and optional port findings until validation resolves dependencies.
Authentication rejection is distinct from inconclusive transport or TLS failures.

### Validate through an OAuth2-protected verifier

Custom YAML HTTP validators support the [OAuth2 auth block](../rules/overview.md#oauth2-authentication-for-http-verification-services).
Reuse one `Validator` (or its clones) for a session so concurrent checks share
access tokens, expiry refresh and failure cooldowns. The scanner itself stays
offline; provider requests begin only when validation is explicitly invoked.

The [runnable example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/oauth2_validation.rs)
loads your custom rule and scans a local file before validating its findings:

```bash
cargo run \
  -p kingfisher-scanner \
  --features validation \
  --example oauth2_validation \
  -- company-rules.yml input.txt
```

For `ValidationEngine`, reuse the engine or pass a cloned
`validation::OAuth2TokenCache` through `oauth2_token_cache` when creating engines
for individual checks. Keep this cache scoped to one application's validation
session; tokens are stored in memory. HTTPS token/verifier requests always use
strict TLS and retain environment proxy/`NO_PROXY` policy. Only explicitly allowed
loopback plain-HTTP token/verifier requests bypass proxies and connect directly;
both transports disable redirects. This exception does not affect other validator
traffic. Existing `HttpValidation` struct literals must include `auth: None` when
service authentication is not required; see the [2.0 migration](#migrating-to-rules-and-scanner-20).

### Use the validation builder

```rust
use std::time::Duration;
use kingfisher_scanner::Validator;

let validator = Validator::builder()
    .timeout(Duration::from_secs(10))
    .concurrency(4)
    .max_response_bytes(1024 * 1024)
    .build()?;
let results = validator.validate_findings(findings).await;
for result in results {
    if result.finding.rule().visible() {
        println!("{}: {:?}", result.finding.rule_id, result.outcome);
    }
}
```

Reuse the scanner and validator in application state. `validate_finding(&finding)`
checks a standalone finding. Use `validate_finding_with_context(&finding, &findings)`
for one finding with supporting credentials, or `validate_findings(findings)` for a
whole scan. Batch results preserve input order and include invisible helpers; filter
those only after validation. Clones share the client's connection pool and the
concurrency limit. Dropping the validation future cancels its pending orchestration;
no detached validation tasks are created by the batch runner.

| Builder option | Default / behavior |
| -------------- | ------------------ |
| `concurrency(n)` | 8 checks across the validator and its clones; zero is rejected |
| `timeout(duration)` | 10 seconds per started check, including waiting for a shared permit, DNS, and multi-step requests; zero disables Kingfisher timeouts |
| `retries(n)` | Zero YAML HTTP retries by default; retries share the total deadline and rebuild multipart bodies |
| `max_response_bytes(n)` | 1 MiB for YAML HTTP responses; oversized bodies yield `Unavailable`; zero disables YAML HTTP, Betterleaks, and gRPC body caps |
| `client(reqwest_client)` | Default client verifies TLS and disables redirects; injected clients must supply their own TLS, proxy, and no-redirect policy |
| `variable(name, value)` | Trusted template/Betterleaks environment variable, for example `GITHUB_API_BASE_URL`; capture/component values take precedence |
| `allow_internal_ips(true)` | Opt in for trusted local/private services; false by default |

The HTTP client is used by YAML HTTP, Betterleaks HTTP requests, Raw HTTP flows,
and Coinbase. SDK, database, and gRPC helpers own their transports. All dispatches
share the outer deadline and concurrency bound. `timeout(Duration::ZERO)` also disables
Kingfisher protocol-helper timeouts; best-effort SMTP cleanup remains bounded so
it cannot delay an already established authentication result indefinitely.
Injected HTTP clients retain their own settings.
Positive body-size settings apply to YAML HTTP; Betterleaks and gRPC retain their
1 MiB defaults unless `max_response_bytes(0)` disables body caps. These policies
are scoped to each validation future and do not change concurrent validators. The resolver checks are not a
DNS-pinning guarantee or a substitute for application network policy.

### Shared execution with the CLI

`Validator`, CLI scans, and `kingfisher validate` all call the same
`validation::ValidationEngine`. It dispatches rules, executes protocols, and returns
explicit outcomes. Component eligibility and bounded candidate search are also shared;
CLI rate limiting and scan caches remain application-owned. Provider responses cannot silently turn an inconclusive outcome
into an inactive credential through HTTP-status inference.

CLI scans keep content limits and deadlines independent: `--no-limits` lifts
content caps, and `--no-timeouts` disables scan operation deadlines. For embedded
validation, use `timeout(Duration::ZERO)` and `max_response_bytes(0)` independently.

Most applications should use `Validator`. Advanced integrations that already resolve
rule variables can use `ValidationEngine::new(&client, &parser).validate(&rule, &globals)`.
Supply uppercase scalar variables including `TOKEN`, a parser configured with
`kingfisher_rules::register_liquid_filters`, and a client with redirects disabled.
Configure its deadline, retries, private-network policy, and typed-validator TLS policy
explicitly. This lower-level API does not associate findings or bound concurrency.
`ValidationResult` exposes outcome, reason, HTTP status, and a potentially sensitive
`response_body`; Debug omits that body and the type has no Serialize implementation.
The high-level `ValidatedFinding` omits provider responses entirely.

Successful low-level Betterleaks responses include
[allowlisted identity metadata](../rules/overview.md#validation-response-identity-metadata)
for supported provider capabilities, such as AWS's caller ARN or a Hugging Face
username. These summaries reuse validation evidence without additional requests
or analysis; the full private analysis handoff is never reported. Treat response
metadata as sensitive account information. High-level Rust and Python result
representations and serialization remain unchanged.

YAML HTTP checks require a nonempty status, word, or header matcher. Empty matchers
and JSON-validity checks alone cannot prove authentication. Multipart `file` parts
send rendered content as bytes; they do not read paths from the host filesystem.

### Supporting credentials and validation outcomes

Pass the complete raw results from **one scan input** into each batch. Components
must have the same blob ID and encoding as the primary finding, and satisfy the
rule's `within` constraint when present. Distinct competing values yield `Skipped`
with `AmbiguousDependency`; required absent values yield `MissingDependency`.
Repeated occurrences of the same component value are accepted. Explicit supported
`verify_candidates` opt-ins permit bounded try-and-verify pairing; otherwise narrow
the credential block or supply unambiguous context. Use `scan_blob_with_context`
and `with_scan_context` for full-match windows, decoded-buffer isolation and ranking.
Do not combine unrelated file results into one batch.

The dispatcher supports YAML HTTP (including inline multipart), Betterleaks
expressions and multi-step flows, and the enabled typed/Raw/gRPC validator families.
`validation` exposes the high-level API and all supported families, including
offline key-material checks. Rules without a validator produce
`NotAttempted`; `Assumed` stays distinct from live proof; non-authoritative rules
remain `NotAttempted` with a `NonAuthoritative` reason. The API does not revoke credentials or perform access mapping.

HTTP matchers must encode reliable authentication evidence; negative matchers retain
the YAML rule semantics. A matching response reports activity;
HTTP 401 is rejection, while unexpected bodies, 403, rate limits, redirects, server
errors, and network failures remain inconclusive unless a provider-specific
validator has stronger evidence. Legacy protocol helpers that return an ambiguous
`false` are conservatively reported as `Unavailable`. Local Ethereum derivation
remains `LocallyDerived`, not `VerifiedActive`. Inspect outcomes directly instead
of inferring them from the optional HTTP status.

`ValidatedFinding` retains raw credentials until explicitly redacted. Its debug
output omits credentials and it has no automatic serialization implementation.
Serialize selected metadata or its redacted finding. Error reasons omit raw
provider bodies, URLs, and capture values.

### Verify an integration before shipping it

Run copied examples with synthetic inputs before connecting real providers. Cover a
clean input, a detected token, unreadable input, and provider rejection, throttling,
and unexpected-success bodies. Preserve detection results when validation is
inconclusive. In this repository, run the portable example checks with:

```sh
python3 -m unittest discover -s scripts/tests -p test_library_examples.py -v
```

## Loading and Compiling Rules

Compile once and share the database. Preserve catalog metadata with
`RulesDatabase::from_rule_collection`; converting the loaded collection into a
`Vec<Rule>` loses its database-level source prefilter.

For custom files, add `kingfisher-rules = "5.0.1"` and use:

```rust
use kingfisher_rules::{Confidence, Rules, RulesDatabase};

let rules = Rules::from_paths(["rules/company.toml"], Confidence::Low)?;
let database = RulesDatabase::from_rule_collection(rules)?;
```

Both the Kingfisher rule format (`.yml`/`.yaml`) and Betterleaks TOML (`.toml`) are
fully supported by `Rules::from_paths`, including directories containing both formats.
Betterleaks TOML rules receive the `custom.` namespace. See [rule authoring](../rules/overview.md).
Missing files, malformed rules, and compilation failures return errors.
The built-in catalog is embedded; loading it performs no rule downloads.

Programmatic private rules can use a constructor instead of a complete schema literal:

```rust
use kingfisher_scanner::{Rule, RuleSyntax, RulesDatabase};

let mut syntax = RuleSyntax::new(
    "acme.service-token", "Acme service token", r"(acme_[a-z0-9]{16})",
);
syntax.min_entropy = 2.0;
let database = RulesDatabase::from_rules(vec![Rule::new(syntax)])?;
```

Construction supplies medium confidence, visibility, and no validators, filters,
or entropy threshold. Compilation validates the pattern. Use one capture for the
reported secret; Vectorscan patterns cannot use lookaround.

## Scanner Configuration

```rust
use kingfisher_scanner::ScannerConfig;

let config = ScannerConfig {
    redact_secrets: true,
    enable_dedup: false,
    ..Default::default()
};
```

Pass it to `Scanner::with_config(Arc::clone(&database), config)`.

| Setting | Default | Contract |
| ------- | ------- | -------- |
| `enable_base64_decoding` | `true` | Scan one Base64 decoding layer in addition to ordinary content |
| `enable_dedup` | `false` | Opt in to suppressing previously reported content at the same source path |
| `min_entropy_override` | `None` | Use each rule's threshold; an override applies to every rule |
| `redact_secrets` | `false` | Replace returned secret and capture values with `[REDACTED]` |

Deduplication is scoped to one scanner and cleared by `reset_dedup()` or dropping
that scanner. Concurrent first scans may both report findings, and in-flight scans
may commit entries after a reset. Finish them before resetting a batch. Source paths are
compared as supplied, without canonicalization. The cache retains entries for scans
that returned findings; it grows until reset. Leave it disabled for request-oriented
services or when every file occurrence must be reported.

## Scanning Methods

For reuse across processes, add `kingfisher-rules = "5.0.1"` to your dependencies and load the collection with
`kingfisher_rules::RulesDatabase::from_rule_collection_with_cache` and
`kingfisher_rules::RuleCacheConfig::from_dir_or_env(None)` (or `RuleCacheConfig::new(path)`).
This is the CLI/Python compiled content-database cache and honors `KF_RULE_CACHE_DIR`.
Entries require the same native engine build and exact binding versions, plus
compatible architecture, pointer width and endianness. Cache read failures and native CPU/version rejection fall back to
compilation; writes are best effort. Confirmation regexes and path/finding filters
still initialize per database. Existing uncached Rust constructors remain uncached.
`RulesDatabase::cache_status()` reports `Loaded`, `Stored` or `Bypassed`, so
applications can require persistence when prewarming. Cache directories must be
trusted; unsafe ownership, permissions or symlinks bypass caching. Without a
per-user directory, automatic cache configuration disables disk use. SHA-256
checks payload integrity before native deserialization.

The four methods below return `anyhow::Result<Vec<Finding>>`.
`scan_blob_with_context` returns `anyhow::Result<ScanOutput>` with both
`findings` and `context`. Propagate errors so callers can distinguish a failed
scan from a successful scan with no findings.

An error evaluating a Betterleaks filter, including a malformed custom
`betterleaks_filter`, fails the entire scan call for that input. No partial findings
are returned, including findings from other rules. This applies to ordinary and
Base64-decoded content: propagating the error prevents a failed filter from silently
keeping a finding that should have been filtered. Fix the rule and retry the input.

| Method | Input and behavior |
| ------ | ------------------ |
| `scan_bytes(&[u8])` | Borrows input except when encoding normalization requires allocation; no source path |
| `scan_file(path)` | Opens a file, preserving its path for path-aware rules; returns I/O errors |
| `scan_blob(&Blob)` | Reuses an existing blob; no source path |
| `scan_blob_at_path(&Blob, &str)` | Reuses a blob with an explicit path for filters and path predicates |

A scan performs detection and filtering, including entropy, catalog filters, and
component requirements. It does not run validators, revoke credentials, traverse
remote repositories or reproduce every CLI pipeline stage. Optional `git`,
`archives`, `extraction` and `context` features provide explicit local enumeration,
transforms and detection policies; see the sections below.
Enabling a validation feature does not change this boundary.

## Working with Findings

Findings own their strings and remain usable after the scan input is dropped.
They hold an `Arc<Rule>` for rule metadata. Results may include invisible component
helpers; filter with `finding.rule().visible()` when displaying user-facing detections.
Use `rule_id`, `rule_name`, `confidence`,
`entropy`, `location`, and `is_base64_encoded` for reporting. `secret` and `captures`
contain credentials unless redaction is enabled.

Redaction happens after component matching and fingerprint computation. It covers
all returned capture values as well as the primary secret. It is output redaction,
not secure erasure of input, rules, or temporary memory. Findings can still contain
sensitive metadata such as locations and fingerprints.

Offsets are zero-based, end-exclusive byte offsets; lines are one-based and columns
are zero-based byte columns. UTF-16/32 input is normalized to UTF-8, and reported
positions refer to that normalized content. For Base64 matches, the location covers
the encoded region in the outer content. It is not a decoded-secret offset.
Finding order is unspecified. Numeric fingerprints and native database caches are
implementation details, not stable persisted identifiers or storage formats.

## Parallel Scanning

`Scanner`, `RulesDatabase`, and `ScannerPool` are `Send + Sync`. Compile once and share
with `Arc`; native scratch space is allocated per worker thread. Default scans are
independent, including repeated scans of the same content.

The API is synchronous and CPU-bound. Async applications should use blocking workers
or their own bounded thread pool. The library does not initialize a Tokio runtime,
logging subscriber, process allocator, or global executor for scanning.

`ScannerPool` is a lower-level API for native scanners. Prefer `try_with`, which
returns allocation and reentrant-borrow errors. A callback must not recursively
borrow the same pool on the same thread. `with` panics for those errors; it does not
permit overlapping mutable borrows.

The application matcher, embeddable scanner, source-path prefilter, and
finding-filter helpers share one pool implementation in the rules crate. The
existing `kingfisher::scanner_pool::ScannerPool` and
`kingfisher_scanner::ScannerPool` paths refer to that same type. The pool owns its
database and drops thread-local scanners first. Its callback cannot return a
scanner borrowing that database. A fallible callback produces a nested `Result`;
propagate both layers with `pool.try_with(|scanner| scanner.scan(bytes, callback))??`.

## Credential Validation (Optional)

No validator features are enabled by default:

```toml
[dependencies]
kingfisher-scanner = { version = "6.0.1", features = ["validation"] }
```

`validation` enables all supported validators and revocation: HTTP, gRPC,
Betterleaks expressions, Raw, Ethereum, AWS, Azure, Coinbase, GCP, JWT, and databases.
Without it, the crate provides scanning only. The old `validation-*` feature names
remain compatibility aliases; each enables the complete `validation` feature.

### Validate findings

Enable `validation` for the full built-in validator catalog. `Validator` makes provider requests
only when called. Use it on findings from one input and redact each result before
logging or serializing it:

```toml
[dependencies]
anyhow = "1"
kingfisher-scanner = { version = "6.0.1", features = ["validation"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use kingfisher_scanner::{Finding, Validator};

async fn validate(findings: Vec<Finding>) -> anyhow::Result<()> {
    let validator = Validator::builder().concurrency(4).build()?;
    let report: Vec<_> = validator
        .validate_findings(findings)
        .await
        .into_iter()
        .filter(|result| result.finding.rule().visible())
        .map(|result| {
            let result = result.into_redacted();
            (result.finding.rule_id, result.outcome)
        })
        .collect();
    println!("{report:?}");
    Ok(())
}
```

Validation is a separate, explicit step. It may send candidate credentials to
provider APIs according to the selected rules. Use it only for credentials and
accounts you are authorized to check.

Prefer `Validator` for rule dispatch and result handling; low-level protocol helpers
remain available. Call validation explicitly. Embedding applications own clients, runtime,
timeouts, and concurrency. Some validator helpers expose process-wide configuration;
isolate or coordinate such configuration instead of changing it per concurrent request.
`ValidationOutcome` distinguishes verified activity from assumptions and local
cryptographic derivation. Do not equate an actionable finding with a live credential.
Provider behavior and network availability are outside the Rust API contract.

## Revoke a credential

For offline preparation with `validation`, use
`scanner.scan_blob_for_preparation_with_control(&blob, logical_path, &control)`
without reading or changing scan deduplication state. With the `context` feature,
`scan_blob_for_preparation_with_options_and_control` also applies detection policies.
It retains overlapping catalog candidates and primaries with missing components for
input diagnostics; other detection filters and normal scans stay unchanged. `validator.input_diagnostics(&candidate, &same_input_findings)`
returns `CredentialInputDiagnostic` values containing a stage, code, variable and
optional supporting detector ID, without secrets, endpoint values or error bodies.
It shares native component windows/defaults and request-template rendering.
Conditional templates may over-report lexical names after a render error, and
provider constraints/Betterleaks branches are not fully established offline.

`validator.with_variables(mapping)` clones execution policy and the pooled client
with explicit overrides. `validate_prepared_findings(candidates, &context).await`
validates only selected candidates, skips unresolved validation inputs without eligible candidate verification before
provider work and retains supporting context without checking helpers separately.
Live results retain `input_diagnostics`; missing revocation-only template inputs
prevent resolved action inputs even when validation proves activity.
`ValidatedFinding::same_revocation_target(&other)` compares original rule/action
definitions and complete resolved inputs for application-owned deduplication.
Python adds text/file preparation and batch convenience methods over these shared
primitives; see [the SDK workflow](../reference/python-bindings.md#revoke-a-batch-explicitly).

`kingfisher-scanner::Revoker` dispatches built-in or custom rules to HTTP,
multi-step HTTP, Betterleaks expressions, AWS, and GCP revocation. Enable `validation`
for all of them. No dependency on the CLI crate is needed.

[Provider contracts and inputs](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/revocation-sources.md)
document credential-family-specific limits, including owner/manual RubyGems revocation.
Owner-ID actions require the full candidate in the corresponding `*_VALUE` input and an exact
owner-supplied key ID; they do not identify keys from masked list entries. Supply management
credentials and inputs explicitly through the variables map. New GitHub App reports and pending
GCP operations return indeterminate errors rather than confirming completion. Existing
GitHub/Hugging Face 202-only primary matchers retain their acceptance semantics.

Rules 3.1 adds `BetterleaksExpr::env_input_vars()` for tooling: it returns sorted, deduplicated,
case-preserved literal `env.get("NAME")` names from the AST, not the process environment.
It ignores dynamic arguments and `env.getOrDefault`. Discovery does not determine which
branch executes or make every discovered input mandatory; it does not inspect source/analyze
programs when used on the revocation expression. Existing rule formats and SDK signatures
are unchanged.

For scanned credentials, pass a verified active `ValidatedFinding` directly to
`Revoker::revoke_validated(&result).await?`. The result's `credential` retains a
`ResolvedCredential` with validation variables, one representative supporting
finding per dependency and
optional `RevocationInputs`. Revocation uses that original rule and snapshot; AWS
catalog bindings automatically supply the secret-access key and `AKID` from the
validated pair. No dependency-window logic or credential environment lookup is
needed in the application. Missing/ambiguous components and non-active or redacted
results are rejected before requests. `revocation_supported()` reports rule support;
`credential.revocation_reason` reports missing or invalid action bindings. The
low-level `revoke(rule, secret, variables)` method below remains available.

These input types contain secrets and deliberately omit values from `Debug` and
do not implement serialization. `ValidatedFinding::into_redacted()` also drops its
retained credential inputs. Validation never calls revocation automatically.

```toml
[dependencies]
anyhow = "1"
kingfisher-scanner = { version = "6.0.1", features = ["validation"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use std::collections::BTreeMap;
use kingfisher_scanner::{Revoker, Rule, get_builtin_rules};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let rules = get_builtin_rules(None)?;
    let syntax = rules.rules.get("betterleaks.github-pat")
        .ok_or_else(|| anyhow::anyhow!("Rule not found"))?;
    let rule = Rule::new(syntax.clone());
    let secret = std::env::var("TOKEN_TO_REVOKE")?;
    let variables = BTreeMap::from([
        ("GITHUB_API_BASE_URL".into(), "https://api.github.com".into()),
    ]);
    let result = Revoker::new()?.revoke(&rule, &secret, &variables).await?;
    println!("{}: revoked={}", result.rule_id, result.revoked);
    Ok(())
}
```

This example makes a real revocation request. Scanning and validation never invoke
revocation automatically. Select and authorize the credential before calling it.
Supply companion variables and endpoint overrides as case-sensitive map entries
(e.g. `AKID`, `KEY_ID`, or the endpoint variable used by your rule). `TOKEN` is
reserved for the secret argument. The runner does not read environment variables
or apply CLI endpoint defaults.

The default client uses strict TLS and disables redirects. `Revoker::with_client`
accepts an application-owned client for HTTP rules; AWS and GCP use their own
transports. HTTP rules can reach internal addresses, so callers own endpoint policy.
HTTP rule requests are not retried. AWS STS identity lookup may retry transient
failures, but IAM mutations retry only definitive throttling responses, with at most three attempts and SDK retries disabled.
Mutating HTTP 429 responses have unknown outcomes because a custom endpoint may rate-limit
after applying the action; they are never retried.
The default total deadline is 10 seconds;
change it with `Revoker::timeout`. `Revoker::error_category` classifies failures without returning endpoint URLs or
provider bodies, for applications that need safe operational logs. A timed-out
request may already have revoked the
credential. Results include the rule identity, success flag, optional HTTP status,
and response message. Provider responses and errors may contain sensitive data.
Missing revocation configuration, execution
failures (including transient HTTP statuses such as 429 or 503) return errors;
a response evaluated by the rule that fails its matcher returns
`revoked: false`.

For AWS-specific control and structured outcomes, call
`validation::revoke_aws_access_key_with_options`. `AwsRevocationOptions::default()`
self-deactivates the key. `AwsRevocationCredentials` selects self or responder signing;
construct responder options with `AwsRevocationOptions::responder(&SdkConfig)` and
optionally call `with_target_user_name`, `with_region`, or `with_attempt_timeout`.
The name is used directly in responder mode and checked against the STS identity in self
mode. Responder configurations retain their region unless overridden; self-revocation
defaults to `us-east-1`. Deletion requires
`AwsRevocationAction::Delete`. Inspect the returned `AwsRevocationResult`, and treat
`AwsRevocationStatus::Unknown` as a mutation that may have succeeded: verify the key
state before retrying.

See the [runnable example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/revoke.rs).

## Build and Deployment

The native Vectorscan backend is pinned to published **0.1.4**, supporting x64 and
ARM64 on macOS, Linux GNU/musl, and Windows GNU/LLVM or MSVC. Cargo downloads and
verifies the matching native archive on supported targets. The existing CLI
Makefile Windows release recipes remain GNU/LLVM-MinGW; Rust embedding and the
Node SDK also use the MSVC targets. For offline builds, cache
Cargo dependencies and native prerequisites, configure `VECTORSCAN_PREBUILT_DIR`
or `HYPERSCAN_ROOT`, and set `VECTORSCAN_OFFLINE=1`. See [publishing](https://github.com/mongodb/kingfisher/blob/main/docs/PUBLISHING.md)
for extracted-package verification. `--offline` alone does not sandbox build scripts.

MSVC consumers need the matching Microsoft target SDK/linker and C++ runtime.
The published x64/ARM64 archives use the **MSVC 14.44 (Visual Studio 2022)** STL/CRT
baseline and support newer compatible toolsets, including VS 2026. Deployed
MSVC binaries using the dynamic CRT need the architecture-matched **VC++ v14
Redistributable 14.44 or newer**, independent of build-tool installation. Select a
developer environment with the matching target's C++ tools; updating only Windows
SDK headers or adding MinGW libraries cannot supply the Microsoft C++ runtime.
To explicitly compile the bundled source, set `VECTORSCAN_BUILD_FROM_SOURCE=1`.
No local `HYPERSCAN_ROOT` override is required for normal archive builds. Source
builds use clang-cl, Ninja and standalone Boost headers with Microsoft's SDK/STL;
cl.exe cannot compile Vectorscan's GNU extensions. MSVC archives use the dynamic
CRT (`/MD`); `crt-static` consumers select matching `/MT` source builds. Installed
library overrides must match the target ABI, architecture and CRT.

The rules and scanner crates configure docs.rs to compile vendored Vectorscan source
for Linux x64, avoiding archive downloads in its network-blocked build environment.

Large files can be memory-mapped by `Blob::from_file`; the application must ensure
mapped files are not modified or truncated while in use. Set application-level
input limits and bound worker counts for untrusted or large workloads.

The full application's library is available separately:

```toml
kingfisher = { package = "kingfisher-bin", version = "2.25.0" }
```

It carries CLI dependencies and all validator features. The stable embedding
contract described here applies to the three focused library crates within each
stable major; prefer those for detection, validation, and revocation integration.

If you construct the application crate's CLI types with Rust struct literals,
add `no_safe_list: false` to `ScanArgs` and `no_safe_list: None` to `FiltersConfig`
when upgrading to 2.23.0. These values preserve the default placeholder filtering.

For 2.24.0, set `ContentFilteringArgs.exclude_vendor` to `false` and
`FiltersConfig.exclude_vendor` to `None` to preserve full scan coverage.
Timestamp types in the application crate also migrated from `chrono`/`time` to `jiff`:
`ContentFilteringArgs.modified_after` (`Option<jiff::Timestamp>`),
`parse_modified_after` (`Result<jiff::Timestamp, String>`),
`datetime_to_system_time` (`jiff::Timestamp -> Option<SystemTime>`), and
`JiraComment.created` / `JiraComment.updated` (`Option<jiff::ZonedDateTime>`).

## API Stability

The focused crates follow semantic versioning. Pair core 3.x (`gix` 0.91),
rules 5.x (`BetterleaksValidation::expr_semantics`) and scanner 6.x when
sharing public types. See the [migration guide](#dependency-modernization-migration)
before crossing major versions. Within a stable major, these guarantees apply.

- Existing reachable public Rust items, signatures, fields, trait implementations,
  and feature names remain compatible. Hidden-but-public items are not exempt.
- Removing public items, changing field types, adding fields to exhaustive structs,
  adding variants to exhaustive enums, or incompatible public dependency type changes
  requires a major release. Deprecation can precede removal but does not permit it
  within the same major.
- Documented defaults, error propagation, location semantics, and redaction behavior
  are behavioral contracts covered by regression tests.
- Existing documented serialized field names and enum spellings are retained. New
  optional data may be added where compatible; consumers should accept unknown fields.
- Rust 1.99 is the minimum supported compiler for this release. Dependency updates must
  preserve that minimum and pass feature and consumer checks.

Catalog content, match counts, provider responses, diagnostics, finding order,
fingerprints, and native cache bytes can change without a major API release.
Fixing incorrect detections is not a promise to preserve previous findings.
Pin exact crate versions and retain `Cargo.lock` when reproducible detector results
matter, and review catalog provenance when upgrading.

CI runs public consumer regression tests, README doctests, default/all-validator
builds, and `cargo-semver-checks` against the pull request's base revision. After
publication, release checks must also compare against the last published compatible
library version (see [publishing](https://github.com/mongodb/kingfisher/blob/main/docs/PUBLISHING.md)). Static API checks do not prove all
behavior; review and behavioral tests remain required.

### Dependency modernization migration

Upgrade direct dependencies to core `3.0.1`, rules `5.0.0`, and scanner `6.0.0`.

Rules 5.0 marks `BetterleaksAccessMapHandler` `#[non_exhaustive]` and adds new
provider variants (`Digitalocean`, `Terraform`); add a wildcard arm when matching
on it from downstream crates.

With the `validation` feature, scanner 6.0 replaces the database driver types in
two public signatures. `validation::mysql::parse_mysql_url` returns `Result<MysqlUrl>`
(previously `mysql_async::Opts` on success). `validation::postgres::parse_postgres_url`
returns `Result<PostgresConfig>` (previously `tokio_postgres::Config` on success).
Update type annotations and read the public fields on the new structs. Applications
that need a driver-specific configuration should parse the URL with their driver.

The full application package follows the CLI version (`kingfisher-bin`).
Focused-crate major bumps cover exposed Rust dependency and schema types, not a rule-file
migration: existing Kingfisher YAML, Betterleaks TOML, CLI flags, and Python/npm runtime
APIs remain compatible. TOON report compatibility is described below.
The focused crates still require Rust 1.99+.

- **Git types (`gix` 0.91):** core `3.0.0` and scanner `5.0.0` now use `gix` 0.91
  (upgraded from `gix` 0.90 in core 2.x / scanner 4.x). Align any direct `gix`
  dependency when constructing `CommitMetadata`, converting `BlobId` to/from Git
  object IDs, or using scanner `git::GitCommit`, `git::GitInput`, and `git::GitEvent`.
  Public `gix::ObjectId` and `gix::date::Time` come from new incompatible dependency
  versions; old values cannot be passed directly. Core's error conversion is
  `From<gix::Error>` (replacing `From<gix::open::Error>` since core 2.0). The full
  application also re-exports the new `gix`, `Repository`, and `ThreadSafeRepository` types.
- **Rules/scanner/core pairing:** scanner 5.x re-exports core 3.x (`Blob`, `BlobId`)
  and rules 4.x types. Rules `4.0.0` adds `expr_semantics: BetterleaksExprSemantics`
  to `BetterleaksValidation`; Rust struct literals can use
  `BetterleaksExprSemantics::Legacy` to preserve existing evaluator behavior, while
  existing YAML/TOML rule files default to it automatically. Update direct core, rules,
  and scanner dependencies together rather than mixing majors.
- **JWT keys:** scanner validation now uses `jsonwebtoken` 12. Align direct
  dependencies when constructing `jwt::ValidateOptions::fallback_decoding_key`;
  its `DecodingKey` type comes from that major version. HMAC key constructors
  return `Result` and reject empty keys. JWT verification also rejects unsupported
  critical header extensions and malformed audience claims.
- **Application Jira integration:** `kingfisher::jira::JiraIssue` is a local DTO,
  no longer an alias for `gouqi::Issue`. It retains `self_link`, `key`, `id`, the
  complete raw `fields` map, and typed `field::<T>(name)` access. The latter now
  returns `Option<serde_json::Result<T>>`; replace other `gouqi` convenience methods
  with typed field or raw JSON access. `comments()` returns local `JiraComments`;
  `fetch_changelog` returns local `JiraChangelog`. Nested user/comment/history types
  are local too, and comment bodies are `serde_json::Value`. `JiraHistory::author`
  is `Option<JiraUser>` so anonymous edits parse, and `fetch_changelog` follows all
  pages. Update explicit type annotations; exported issue, comment, and changelog
  artifact formats are preserved.
- **YAML error inspection:** the parser is now `yaml_serde`, while rule-loading
  functions retain `anyhow::Result` and `RulesError` variants are unchanged.
  Concrete parser sources are implementation details; callers that explicitly
  downcast them should use `yaml_serde::Error` instead of `serde_yaml::Error`.
  Ordinary YAML/TOML loading and error-context handling need no changes.
- **TOON reports:** CLI 2.x retains the `toon_format` 0.5 wire format, including pipe
  delimiters, two-space indentation, safe dotted-key folding (depth two), and existing
  empty-array and nested-row layouts. No TOON parser or snapshot migration is required.
- **CLI enum display:** formatting no longer uses the `strum::Display` derive,
  but the public trait remains `std::fmt::Display`. Existing `to_string()` output
  and `clap::ValueEnum` spellings are retained; there is no replacement strum trait
  to import or implement.

JWT validation shares the AWS-LC backend with other clients. The optional
`validation` feature also retains current RSA verification support so existing
weak RSA credentials remain detectable; this does not enable weak-key signing.

The CLI flags, existing serialized report fields, and SDK runtime interfaces do
not change merely because these Rust dependencies changed. Python and npm SDK
versions remain independent of the Cargo library and CLI versions.

### Migrating to rules and scanner 3.0

Upgrade both crates to `"3.0.0"`; scanner 3.x exposes rules 3.x types.
Existing YAML/TOML files and Python APIs remain compatible. Core uses the compatible 1.0.6 patch;
CLI 2.15.0 and Python SDK 1.6.0 are independently versioned.

- `HttpRequest` literals need `fallback_urls: Vec::new()`; `url` remains a string.
- `RuleSyntax` literals need `specificity: 0`, `tags: Vec::new()`,
  `keywords: Vec::new()`, `fallbacks: Vec::new()`, and `betterleaks_path_only: false`. Prefer
  `RuleSyntax::new` followed by field updates to inherit defaults.
- `BetterleaksValidation` literals need `analyze: None` unless analysis is configured.
  Exhaustive `Revocation`/`BetterleaksExpr` matches must handle the added variants.
- `CachedResponse` literals need `endpoint_variables: Default::default()`;
  `CachedResponse::new` initializes this private endpoint context automatically.

### Migrating to rules and scanner 2.0

This is a **Rust source/type migration, not a rule-file migration**. Existing
Kingfisher YAML and Betterleaks TOML files continue to load unchanged through
`--rules-path` and the Rust/Python loaders. OAuth2 service authentication is
strictly opt-in; rules without `auth` do not need OAuth2 configuration or credentials.

- Upgrade `kingfisher-rules` and `kingfisher-scanner` dependencies together to
  `"2.0.0"` where both are used. The scanner's public `Rule`, `RuleSyntax` and
  `RulesDatabase` types/re-exports now come from rules 2.x; rules 1.x types are
  distinct and cannot be passed to scanner 2.x APIs.
- `HttpValidation` gains the exhaustive public field
  `auth: Option<Box<HttpValidationAuth>>`. Add `auth: None` to existing literals.
  To authenticate a verifier, set
  `auth: Some(Box::new(HttpValidationAuth { oauth2: config }))`; the new
  `kingfisher_rules::OAuth2Config` holds `OAuth2PasswordCredentials` in `ropc`.
  All three auth types are exported from `kingfisher_rules`. YAML rules omitting
  `auth` remain valid; see the [OAuth2 schema](../rules/overview.md#oauth2-authentication-for-http-verification-services).
- Core uses the compatible 1.0.4 patch; the CLI stays at 2.14.0 and the Python SDK
  uses the independent 1.5.0 minor release. This Rust source/type migration does not
  introduce a Python API major break.

### Migrating from the 0.1 API

- `scan_bytes` now returns a `Result`; use `?` or handle the error.
- Repeated calls return findings by default; explicitly enable cross-call deduplication
  when wanted. Deduplication now includes the source path.
- Remove unused `language_hint` and `max_base64_depth` fields from `ScannerConfig`.
  Default Base64 detection scans one decoding layer; the opt-in detection policy
  supports bounded nested decoding.
- Redaction now uses `[REDACTED]` for secrets and captures, and preserves the unredacted
  fingerprint. It no longer reveals a secret prefix.
- `SerializableCapture` owns its name and value strings. The leaking `intern` helper
  is removed; use owned strings. `raw_value()` borrows from the capture.

## See Also

- [Rule authoring](../rules/overview.md)
- [Publishing and package versions](https://github.com/mongodb/kingfisher/blob/main/docs/PUBLISHING.md)
- [CLI usage](../usage/basic-scanning.md)

## Shared archive extraction

The optional `kingfisher-scanner` feature `archives` exposes the CLI/Python archive
helpers in `archive::decompress` and their budgets in `archive::limits`.
`Scanner` methods continue to scan their supplied content without enumeration or
extraction. Extract explicitly and pass member bytes and logical paths to
`scan_blob_at_path`. Legacy best-effort extraction can skip entries or truncate
content at format limits; use the budgeted helpers below for strict failures.
Python users can compose native filesystem and reachable Git history iterators
with archive expansion through the
[Python input APIs](../reference/python-bindings.md#compose-filesystem-git-history-and-archives).

For strict byte budgets, use
`archive::decompress::decompress_file_with_strict_single_stream_cap_and_limits`
with `ResourceLimits::default()`. It fails on stream-cap exhaustion before parsing
a partially decoded TAR. `decompress_file_with_budget` also accepts a strict
entry budget and `ScanControl`, returning an `ArchiveExpansion` with inspected
entry usage so nested callers can debit one aggregate root budget. Budgeted
TAR/ZIP/ASAR extraction rejects malformed or unsafe members and staging I/O errors
for the whole root, without returning partial members. This is a visible behavior
tightening in scanner 3.0.2 / Python SDK 1.6.2; public signatures and legacy
best-effort CLI defaults remain unchanged.
`extract_zip_archive_in_memory_with_budget` performs bounded ZIP extraction
without temporary storage and reports inspected entry usage. Existing best-effort
entry points keep their truncation behavior. TAR members use independent physical
staging paths while preserving their logical names, including repeated names.

With no output directory, TAR/ZIP extraction returns `CompressedContent::Archive`
with member bytes in memory. To retain disk-backed members, use
`decompress_file_to_temp_with_limits` and keep its returned `TempDir` alive.
`ArchiveExpansion::inspected_entries` counts all inspected TAR/ZIP members,
including directories and non-payload entries, ASAR indexed files, and HWP or MSG streams.
Unsafe TAR/ZIP/ASAR paths fail the entire root rather than being skipped.

Outlook `.msg` extraction returns in-memory members. Attachment names remain
logical paths, so host filename limits do not prevent scanning the message.
`decompress_file_with_budget` counts inspected streams and includes decoded
UTF-8 text, field separators, binary properties and attachments in its byte limit.

Owned directories from `decompress_file_to_temp` use Unix mode 0700; standalone
decoded files created without an output directory use mode 0600 and require caller
cleanup. The umask may restrict these modes further. Windows inherits the
temporary parent's DACL. Choose a protected temporary parent on every platform;
caller-supplied output directories retain their permissions and must also be
protected. Cleanup is not secure erasure and can leave remnants after a crash;
use encrypted or memory-backed storage when needed.

## Optional CLI detection policies and content extraction

Enable `context` for opt-in CLI matching, bounded Base64 decoding, inline-ignore
and HTML/CSS parser policies.
Existing `ScannerConfig` and scanner methods retain their signatures and behavior.
Use `context::DetectionOptions` with `scan_blob_at_path_with_options` for a plain
scan. Its `_and_control` variant also accepts deadlines and cancellation tokens.

```rust
use std::sync::Arc;
use kingfisher_scanner::{Blob, RulesDatabase, Scanner, ScanControl, get_builtin_rules};
use kingfisher_scanner::context::DetectionOptions;

fn main() -> anyhow::Result<()> {
    let database = RulesDatabase::from_rule_collection(get_builtin_rules(None)?)?;
    let scanner = Scanner::new(Arc::new(database));
    let blob = Blob::from_bytes(b"ordinary configuration".to_vec());
    let findings = scanner.scan_blob_at_path_with_options_and_control(
        &blob, "config.html", &DetectionOptions::default(), &ScanControl::default(),
    )?;
    assert!(findings.is_empty());
    Ok(())
}
```

The options entry point enables CLI matching by default: a 4 KiB initial
confirmation window (widened when needed), full-match component windows,
per-rule secret containment suppression, and overlapping Betterleaks credential-URI
fallback suppression. `cli_match_semantics = false` retains the SDK's 64 KiB
confirmation alignment and secret-based component windows. Full-match metadata
stays private; reported locations and the public `Finding` shape are unchanged.

Base64 decoding defaults to two layers and skips the Base64 pass when the
original input exceeds 64 MiB. Raw matching still runs above that limit.
Set `base64_max_depth` independently (zero disables decoding), and use
`base64_max_input_bytes = None` to remove the input cap. `ScannerConfig`'s
`enable_base64_decoding = false` disables decoding regardless of these options.
Nested findings keep the outer encoded region's offsets. Existing scanner methods
retain their one-layer, uncapped Base64 behavior.
Containment checks are separate for raw input and each decoded buffer, preserving
separately encoded sibling secrets even when they share the outer region's offsets.

Inline-ignore and containment filtering run before markup verification, followed
by component requirements, URI fallback suppression, catalog deduplication and
redaction. Interrupted calls return no partial findings and do not commit dedup
state. The dedup key includes blob ID, path and any supplied source attributes.
Detection options are excluded.
With deduplication enabled, use a separate scanner per detection policy.
The markup gate uses shared language inference, bypasses self-identifying/Base64
candidates and retains candidates above 2 MiB or with invalid UTF-8 secrets.
Set `inline_ignores = false` or `markup_context = false` independently.
The parser, inline-ignore, index and confirmation helpers are isolated behind
the explicitly unstable `__cli-internals` feature for CLI orchestration. Embedders should use the supported scanner entry points.

The optional `extraction` feature enables `archives` and exposes
`extraction::sqlite::extract_sqlite_contents[_with_limits]` and
`extraction::pyc::extract_pyc_strings[_with_limits]`. SQLite extraction opens the
supplied file read-only and emits SQL per user table; bytecode parsing extracts
marshal strings without executing Python. These low-level helpers use the CLI's
best-effort limits and may skip/truncate content. Strict counterparts
`extract_sqlite_contents_with_budget` and
`extract_pyc_strings_from_bytes_with_budget` enforce output budgets while
extracting and propagate `ExtractionLimitExceeded` without partial text.
The SQLite reader parses database pages and committed frames in an adjacent
write-ahead log without executing SQL or acquiring SQLite locks. Use a stable
snapshot if writers are active. The reader checks controls during traversal.
`extraction::hprof::extract_hprof_file` and `extract_hprof` parse Java heap dumps
(never executing them) into `hprof-credentials.txt` and `hprof-strings.txt` text
blobs, with the same `ResourceLimits` and `ScanControl` arguments; a dump past the
object caps fails with `ExtractionLimitExceeded::HeapObjects`.
The bytecode helper borrows input bytes and checks controls during parsing. Extraction is explicit and
separate from scanning; findings refer to extracted content. The Python
`expand_content()` adapter stages a separate copy and adds per-input budgets and
cooperative controls. Choose a protected `temp_dir` parent on every platform.
SDK staging directories use owner-only Unix mode 0700 (the umask may restrict it
further); Windows inherits the parent DACL. See
[the SDK guide](../reference/python-bindings.md#extract-sqlite-and-python-bytecode).

### PDF page text

With `extraction`, use
`extraction::pdf::extract_pdf_text_from_bytes_with_budget(bytes, max_bytes, &control)`
to produce `(page-N.txt, UTF-8 bytes)` pairs before scanning. The
`extract_pdf_text_with_limits(path, resources)` and
`extract_pdf_text_from_bytes_with_limits(bytes, resources)` variants follow CLI
resource policy. PDF extraction never returns a partial page set on error.
Undecodable streams are skipped without discarding readable streams/pages;
memory-limit errors still fail the complete extraction.
Use `extract_pdf_text_from_bytes_with_budget_strict(bytes, max_bytes, &control)`
to fail on undecodable page/font streams too, without returning partial pages.
Some codecs can recover corrupt data without reporting an error; neither mode
guarantees complete text coverage.
Use `extract_pdf_text_from_bytes_with_control(bytes, resources, &control)` when
combining CLI resource policy with an existing deadline or cancellation token.

The bounded API applies `max_bytes` separately to input, extracted text, decoded
cross-reference and object streams, and decoded page and font streams. Individual
streams are capped at `min(max_bytes, 32 MiB)`, with at most 10,000 pages per PDF.
Each page that uses a shared stream counts toward the decoding budget.
Repeated page IDs are skipped.
Controls are checked around parsing and between pages, not inside a parser call;
these caps do not bound total process memory. Preserve the original source
provenance alongside synthetic page paths; finding offsets describe extracted
text. No OCR, encrypted PDFs, embedded files, annotations, or Form XObject text.
See the [runnable PDF example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/pdf.rs) and
[CLI fallback behavior](../usage/advanced.md#pdf-text-extraction).

## Optional local Git enumeration

Enable `git` to use `git::GitInputs`, `GitScope`, `GitOptions` and `GitEvent`.
Prepare descriptors once, then scan each `GitEvent::Input` payload with its
repository-relative path. `GitEvent::Skipped` reports explicit oversized or
missing-blob skips; decide whether incomplete coverage is acceptable in the
embedding. The [Git example](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/git_inputs.rs)
shows scoped selection, budgets, controls and redacted reporting.

History traverses every selected merge parent and compares each commit to its
first parent. Identical subtrees are skipped; commit metadata is shared with
`Arc`. Payloads load lazily, while descriptors and ancestry prepare eagerly.
`max_commits` bounds distinct visited commits (including exclusion ancestry),
`max_inputs` bounds distinct raw-path/blob descriptors, and `max_blob_size`
checks object headers before reading payloads. Preparation budget exhaustion
fails rather than truncating coverage. The `ScanControl` deadline covers iterator
lifetime, including time spent by the consumer. Limits are optional and unlimited
by default; configure them for service workloads.

Snapshots, net diffs, staged index content, time ranges, branch roots and stored
unreachable objects are explicit `GitScope` choices. Native acquisition is
read-only and offline. Missing blobs fail unless `skip_missing_blobs` explicitly
requests skipped events; missing trees/commits still fail. Partial clones are
never fetched. Non-UTF-8 paths retain `raw_path` bytes with a lossy display name.
Default ancestor discovery is preserved; set `discover = false` for explicit
repository roots. Revisions use local Git grammar, including reflog expressions.
See [Python Git scope semantics](../reference/python-bindings.md#select-git-scopes-and-retain-provenance)
for provenance and selection details shared by both SDKs.
