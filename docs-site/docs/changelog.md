---
title: "Changelog"
description: "Kingfisher release history: new features, rules, bug fixes, and improvements."
---

# Changelog

All notable changes to this project will be documented in this file.

## [v2.26.0]

### Added

- **Offline text and log-stream redaction (`kingfisher redact`)**: add a zero-network
  CLI command and `kingfisher_scanner::redact::Redactor` library API for redacting
  secrets in UTF-8 files and resilient live log streams—streaming line-by-line by
  default for both stdin and files with multiline PEM protection, bounded parallel
  worker threads (`-j`/`--jobs`, `redact.jobs`, `StreamOptions::jobs`) using
  chunk-level 6-lane SIMD prefiltering and bounded per-worker regex caches while
  preserving exact line order and live-pipe flushing, `--whole` for explicit
  multiline detection up to 32 MiB, `StreamOptions::resilient_stream()`, per-session
  `{n}` numbering, and `--output` to a new file.
  See [Offline redaction](usage/basic-scanning.md#offline-text-and-log-stream-redaction-with-kingfisher-redact).
- **Pure-Rust SIMD scanning engine (`Gate` + `MetaMatcher`)**: replace Vectorscan with
  a pure-Rust HIR literal/prefix/run planner (`crates/kingfisher-rules/src/gate.rs`),
  6-lane interleaved dense Aho-Corasick DFA (`crates/kingfisher-core/src/gate.rs`),
  32-byte `wide` SIMD run summaries (`crates/kingfisher-core/src/gate/runs.rs`), and
  lazily compiled `regex_automata::meta::Regex` confirmation (`MetaMatcher`).
  See [Why Kingfisher Is Fast Without Vectorscan](reference/performance.md).
- **JVM `.hprof` heap-dump extraction**: extract credential-named instance/static fields
  (`hprof-credentials.txt`) and UTF-16 `char[]`/`byte[]` Java string backing arrays
  (`hprof-strings.txt`) from `.hprof` heap dumps (standalone files, Git history blobs,
  and supported archives) with bounded parsing and output budgets, and expose HPROF
  helpers under `kingfisher-scanner`'s `extraction` feature.
- **Updated Betterleaks v2 catalog (603 → 617 built-in rules)**: advance the pinned
  Betterleaks catalog to `3364b2f25368756eba154fd46ff6d68b8d1bd6a1` (**617** total rules:
  **518** Betterleaks, **16** Veles, **83** first-party `kingfisher.*`; **615** selected
  at default `medium` confidence; **381** with validation, **160** with blast-radius
  analysis across **134** Betterleaks v2 `analyze` expressions and **47** native
  access-map handlers, and **56** with direct revocation). Adds 15 Betterleaks rules
  (`dockerhub-personal-access-token-identifier`, `facebook-client-id`, `finicity-app-key`,
  `finicity-app-token`, `finicity-client-id`, `gitlab-client-id`, `intra42-client-id`,
  `linear-client-id`, `linkedin-client-id.2`, `linkedin-client-secret.2`,
  `octopus-deploy-api-key-identifier`, `searchapi-api-key`, `stackradar-api-token`,
  `twitter-oauth2-client-id`, `twitter-oauth2-client-secret`) and retires
  `betterleaks.finicity-api-token`.
- Support `.ndjson` report files in `kingfisher view`.

### Changed

- Building the CLI, Rust crates or native SDKs from source now requires Rust 1.101 or newer.
- **Smaller CLI and fewer dependencies**. On Apple Silicon, the executable shrank
  from 16.21 MB in v2.25.0 to **8.25 MB**. Switching to synchronous thread pools,
  `ureq` and `rustls`, and replacing several large dependencies with compact Rust
  modules reduced the normal dependency graph from 361 to **149 crates**.
- **Faster Git history scanning and lower hot-path overhead**: replace legacy Nosey
  Parker Git and matcher modules with a pure-Rust pack-ordered `gix` scanner
  (`src/scanner/git_packed.rs`, `src/scanner/git_history.rs`) featuring direct
  `.idx`/`.pack` `mmap`, `.idx` OID reuse, bounded delta-base caching, and in-place
  prepass confirmation; pair with zero-allocation Betterleaks finding filters, fast
  inline-ignore and safe-list checks, and selective `[profile.release.package.*]`
  hot-crate tuning (`kingfisher-core = 2`, `aho-corasick = 2`, inner loops at `O3`,
  cold paths at `"z"`).
- **Millisecond cold startup without `.vscdb` disk caches**: compile the pure-Rust
  SIMD gate directly in memory in milliseconds without writing or loading `.vscdb`
  files. Legacy cache flags and APIs (`--no-rule-cache`, `--rule-cache-dir`,
  `KF_RULE_CACHE_DIR`, `rules compile-cache`, `rules prune-cache`, `kingfisher.yaml`
  `rules.cache`/`rules.cache_dir`, and SDK cache options) remain accepted for backward
  compatibility, and `rules prune-cache` still removes legacy `.vscdb` files left by
  earlier releases.
- **Upstream Betterleaks v2 `analyze` parity**: adopt Betterleaks v2 `analyze`
  expressions directly for Airtable, Algolia, Harness, Hugging Face, PayPal, SendGrid,
  Slack, Square, and Weights & Biases, retiring their redundant custom Rust `access_map`
  handlers while preserving blast-radius coverage.
- **Compact report viewer**. Serve a single-file HTML report with a bounded
  synchronous loopback HTTP server and open it in the default browser using
  the operating system’s native launcher.
- Prepare `kingfisher-core` 4.0.0, `kingfisher-rules` 6.0.0 and `kingfisher-scanner` 7.0.0
  for the [Rust API changes](reference/library.md#dependency-modernization-migration).
- Prepare Python SDK 1.7.6 and Node SDK 1.1.6 with the updated shared scanner.

### Removed

- **Retire Vectorscan and all remaining Nosey Parker code**: remove
  `kingfisher-vectorscan`, `kingfisher-vectorscan-sys`, `third-party/kingfisher-vectorscan/`,
  prebuilt Vectorscan archive fetchers/CMake plumbing, `.vscdb` native-cache serialization
  and platform-security modules, and legacy Nosey Parker scanning, `bstring_table`, and
  Git enumerator modules (`src/git_pack_*`, `src/git_repo_enumerator.rs`,
  `src/git_candidate*.rs`, `src/git_metadata_graph.rs`).

### Fixed

- Run upstream Betterleaks detection regexes directly without Vectorscan compile-budget
  rewrites or fallback gates, eliminating Vectorscan-specific regex simplifications and
  Windows MSVC build restrictions.
- Betterleaks validators no longer corrupt binary HTTP bodies: a byte-buffer
  `http.post` body is sent unchanged instead of being converted to UTF-8 text,
  and HTTP responses expose the original bytes as `body_bytes` alongside the
  existing lossy-text `body` and `json` fields.

## [v2.25.0]

### Changed

- Speed up cold Vectorscan rule-cache compilation (~2.2–2.7× faster, e.g. `17.2s → 7.2–8.0s`
  default and `20.9s → 7.8s` with `--confidence low`) and halve `.vscdb` cache file size
  (`10.5 MB → 5.1 MB`) with no scan-time regression and exact detection parity:
  - Proactively simplify expensive single-line balanced-delimiter and YAML subtrees in
    multi-line rules into endpoint-preserving `ExactSuperset` patterns (`[^\n]*`,
    `Flag::default()`, bounded confirmation) while keeping structural headers, line-count
    bounds, keyword anchors, delimiters, and exact secret captures intact.
  - Proactively widen oversized multi-line nested repetitions (such as
    `betterleaks.generic-api-key` under `--confidence low`) before the first native compile
    pass, compiling the entire built-in catalog in a single pass with zero `ApproximateGate`
    fallbacks and zero `ReplayGate` rules at default confidence.
  - Bump rule-cache format version from `10` to `12` so existing caches rebuild cleanly.
- Bump `kingfisher-rules` to `5.0.1`, `kingfisher-scanner` to `6.0.1`, the Python SDK
  (`kingfisher-secret-scanner`) to `1.7.5`, and the Node.js SDK
  (`kingfisher-secret-scanner`) to `1.1.5` to ship the updated rule-compilation engine.

## [v2.24.0]

### Security

- Enforce connect-time DNS-rebinding SSRF checks, bounded response reads, and strict
  redirect, scheme, and endpoint validation across HTTP/gRPC/OAuth2/JWT/database
  validators, access-map modules, cloud and provider connectors (AWS, Azure, GCS, S3,
  Confluence, Jira, Hugging Face, Slack, Teams, Postman, Bitbucket, GitHub, GitLab,
  Gitea, OCI/Docker), alert webhooks, and rule-bundle downloads; block untrusted
  captures and dependencies from overriding reserved provider endpoint variables, and
  redact credentials across logs, URLs, and error messages.
- Harden archive, OCI layer, gist, and document extractors (ZIP, TAR, PDF, SQLite, PYC)
  against path traversal, Windows backslash/ADS/reserved-device paths, symlink TOCTOU
  (`O_NOFOLLOW` on Unix and `FILE_FLAG_OPEN_REPARSE_POINT` on Windows across the CLI and
  Python/Node SDKs), and decompression bombs; propagate truncation markers on partial
  SQLite/PYC extractions, and restrict private temp, cache, baseline, and config files
  to owner-only permissions.
- Bound parser, rule-engine, and Git pack DFS resource usage by capping recursive and
  iterative Betterleaks expression nesting depth, multiline lexer buffers, and per-stack
  plus global DFS frame memory, and harden Git, Docker/OCI digest, and AWS region/SSO
  inputs with strict validation and `--` option terminators.
- Harden `kingfisher view` loopback serving against DNS-rebinding `Host` headers and
  sanitize terminal control/ANSI escape sequences in pretty output and formatted
  commands.
- Harden installer, Husky, pre-commit, Docker, Makefile, and CI/release workflows
  against shell, PowerShell, and expression injection while enforcing HTTPS and SHA-256
  checksum verification.

### Added

- Add `scan --exclude-vendor` (`filters.exclude_vendor`) to exclude common dependency
  directories, lockfiles, and static assets early in the scan pipeline while keeping
  default scans exhaustive.

### Changed

- Prepare `kingfisher-scanner` 6.0.0 with new public return types for
  `parse_mysql_url` and `parse_postgres_url` under the `validation` feature.
  See the [Rust migration guide](reference/library.md#dependency-modernization-migration).
  `kingfisher-rules` 5.0.0 adds dependency and candidate filtering helpers and marks
  `BetterleaksAccessMapHandler` `#[non_exhaustive]` with new provider variants.
  `kingfisher-core` 3.0.1 disables an unused Git dependency feature.
- Speed up Git history scanning without reducing default coverage via a shared
  GreedyDual-Size pack delta-base cache with single-flight coalescing, top-down pack
  delta-tree DFS with lazy piece-table reconstruction, tightened prepass archive
  heuristics with in-place confirmation, AST-derived pre-regex guards and tight
  confirmation windows, and early excluded-blob skipping when `--exclude` or
  `--exclude-vendor` is set.
- Speed up live credential validation and cut its memory overhead via a short-TTL
  SSRF-safe DNS cache with single-flight coalescing, per-host concurrency caps and
  dead-host fast-fail circuit breaking, cached native TLS configs and lazy HTTP
  client initialization, bounded 5s TCP connect timeouts, non-head-of-line-blocking
  SDK batch validation, and concurrent CLI Phase 1/Phase 2 validation with streaming
  per-blob write-back.
- Reduce stripped binary size with pure-Rust read-only SQLite and PDF extractors,
  smaller database and cloud clients, compressed assets, and platform-specific
  linker settings. Release build measurements include Linux x64
  (`36.96 MB` → `21.99 MB`), macOS arm64 (`26.25 MB` → `15.82 MB`),
  Windows x64 (`22.88 MB`), and Windows arm64 (`18.74 MB`).
- Tighten false-positive filtering across eight bundled Betterleaks rules via
  `filter_override` entries in `crates/kingfisher-rules/data/imported-rules-capabilities.yml`:
  `curl-auth-user` and `curl-auth-header` (placeholders, single-sided `<...>`/`{...}`
  templates, escaped shell variables, string concatenation, mock tokens),
  `generic-credential-uri` and `mongodb-connection-string` (unresolved template/variable
  passwords, masked/dummy passwords, `SCREAMING_SNAKE` secret constants, unencoded syntax
  delimiters, regex wildcards), `apollo-api-key.1` (lowercase multi-segment `snake_case`
  identifiers), `slack-webhook-url` (repeated single-character placeholder segments), and
  `datadog-api-key` / `datadog-application-key` (require hexadecimal characters).

### Fixed

- Tighten offline structural `private-key` validation (`malformedPrivateKey`) to reject
  short (`<4`-byte) ASN.1 stubs, non-key nested PEM markers (such as `CERTIFICATE`),
  punctuation/regex-only OpenSSH and PGP stubs lacking a Base64 quartet, mid-identifier
  ASN.1 placeholder names (`EXAMPLE_PRIVATE_KEY`, `MOCK_PRIVATE_KEY`), and abbreviated
  ellipsis header stubs (`MIIE...`) while preserving valid and truncated keys.
- Accept valid non-Rust MongoDB driver query options (such as `uuidRepresentation`,
  `compressors=snappy`, and `waitQueueMultiple`) when parsing `mongodb://` and
  `mongodb+srv://` findings instead of discarding them as malformed URIs.

## [v2.23.0]

### Added

- Compare saved JSON and JSONL scans with `kingfisher diff`. Track new, known,
  resolved, reintroduced and unconfirmed findings across successive comparisons.
  Filter these changes in the report viewer.
- Add `scan --no-safe-list` and `filters.no_safe_list` to review likely placeholders
  while keeping `--skip-word`, `--skip-regex`, and other filters in effect. The built-in
  safe-list remains enabled by default ([#594](https://github.com/mongodb/kingfisher/issues/594)).
- Scan Jira attachments and project properties, and use `--walk-project` for
  archived projects. Select Confluence content by status or space and include
  attachments, version history and database rows. JSON findings now include
  `finding.source_file` alongside the issue or page link.
- Scan Outlook `.msg` text and attachments, including nested archives.
  Thanks to [Nicolas](https://github.com/nclv) for these contributions
  ([#595](https://github.com/mongodb/kingfisher/pull/595)).

### Changed

- Update the bundled Betterleaks catalog from `v2.0.0-rc.17` to `v2.0.3` (609
  rules total, 607 at default `medium` confidence; 355 with validation). Adds
  `betterleaks.dropbox-short-lived-api-token.2`, live validation for 9 providers
  (retiring the temporary AssemblyAI and Deepgram validation overlays), and
  expanded multiline YAML/TOML/object assignment matching; merges
  `bittrex-secret-key` into `bittrex-access-key`, replaces `adobe-client-id`
  with the hidden `adobe-client-secret-identifier` helper, and lowers
  `betterleaks.brave-search-api-key` to `low` confidence to cut false positives.
- Stream per-repository audits using a direct lookup and build the complete
  audit once. JSON reports and the final JSONL audit now include the selected
  rule IDs and a digest of scan filters.
- Speed up HTML triage with one-click validation filters, keyboard navigation,
  paginated occurrences, and a more compact mobile layout.
- Avoid repeated keyword searches, reduce memory use when generating large HTML
  reports, and shrink the CLI by bundling only public viewer assets.
- Reduce duplicate allocations in TOON reports and scan bookkeeping. Embed only
  the pinned Betterleaks TOML needed for offline `useDefault` imports and keep
  the full source archive in the rules crate.
- Process Jira issues in batches. Scan rich text, Jira comment properties and
  Confluence edit notes and upload comments as plain text. Skip excluded
  attachments before download.

### Fixed

- Emit a single JSON, SARIF, HTML or TOON document on stdout for parallel scans.
  Read the JSON summary at `metadata.summary`. Structured formats send rule
  statistics to stderr.
- Honor `--only-valid` and `--validation-filter` when determining scan exit codes.
- Preserve existing findings when selecting files through **Merge reports**.
- Isolate Jira and Confluence downloads so reusing `--git-clone-dir` does not
  rescan earlier results. Cap retries at three per request and omit request
  URLs from transport errors.
- Enforce strict byte limits on decoded Outlook messages. Long filenames no
  longer prevent scanning attachments or messages inside ZIP and TAR files.

## [v2.22.0]

### Changed

- Upgrade the Windows and Linux CLI allocator to mimalloc 3.7.2. macOS release builds
  continue to use the system allocator.
- Detect unprefixed dotted Baseten keys in Baseten assignments, while keeping distinct
  offline format checks and the read-only key-list validator. See
  [provider source notes](https://github.com/mongodb/kingfisher/blob/main/custom-rules/llm-providers/PROVENANCE.md#provider-sources).
- Prepare Python SDK `1.7.2` and npm SDK `1.1.2` with the updated rule catalog.

### Rule migrations

- Composio, E2B, and Firecrawl now report as `betterleaks.composio-api-key`,
  `betterleaks.e2b-api-key`, and `betterleaks.firecrawl-api-key`. Update saved selectors
  to those IDs. Existing Composio project, E2B, and Firecrawl scan selectors still resolve
  to their replacements, but the old E2B and Firecrawl IDs no longer work with direct
  `validate --rule`. The replacement validators use fixed public cloud endpoints without
  requiring explicit `API_URL` context. Use `--no-validate` when scanning self-hosted or
  unknown deployments to avoid sending matching keys to those endpoints.
- The replacements do not detect Composio organization, user, consumer, or longer
  project keys, E2B 64-hex keys, or Firecrawl UUID-shaped keys. Composio project
  validation now uses the Betterleaks categories endpoint and treats HTTP 403 as
  valid. The first-party Alchemy and Infisical rules were also removed without
  provider-specific replacements. Changed rule IDs can create new GitHub Code
  Scanning alerts for findings already reported by SARIF.

## [v2.21.0]

### Security

- Enforce connect-time DNS-rebinding SSRF checks across HTTP/OAuth2/JWT validation
  clients via a custom resolver, extending the same connect-time enforcement to direct
  `validate`, `revoke --fallbacks`, and Betterleaks v2 access-map clients, and harden
  JFrog Artifactory/Xray access-map clients with HTTPS/SSRF validation, disabled
  redirects, bounded timeouts, and redacted URL errors.
- Restrict HTML report links to `http:`/`https:` schemes to prevent `javascript:`/`data:` XSS.
- Disable HTTP redirects and redact sensitive URLs in alert webhook delivery errors.
- Sanitize connector-derived filenames across Slack, Teams, Confluence, and Postman exports;
  restrict Slack file downloads to same-origin or trusted HTTPS Slack hosts with safe redirects.
- Enforce the configured archive byte budget across ZIP extraction helpers.

### Added

- Add `--modified-after <TIMESTAMP>` (with `--git-history none`) to scan only local files
  modified after a given RFC 3339/ISO 8601 timestamp or Unix epoch, checking filesystem
  metadata before opening files ([#591](https://github.com/mongodb/kingfisher/issues/591)).
- Add optional `max_input_bytes` per-input byte limits to Python `Scanner` and `DetectionScanner`
  (preserving unlimited defaults) with bounded file reads before loading oversized files into memory.

### Changed

- Upgrade dependencies across Rust (`gix` 0.91, `jiff` 1.1, `bollard` 0.22, `aws-*`,
  `mongodb` 3.10, `reqwest`/`hyper`/`rustls`, `pyo3` 0.28, `napi` 3.8), Python/uv, npm
  (including TypeScript 6), and `docs-site`; bump `kingfisher-core` to `3.0.0` alongside
  prepared `kingfisher-rules` `4.0.0` and `kingfisher-scanner` `5.0.0`, and refresh
  third-party notices and bundle provenance.
- Refresh bundled rules to Betterleaks v2.0.0-rc.17 with 18 additions, including Composio, E2B,
  Firecrawl, GitHub App client credentials, and Upstash.
- Replace 11 AWS inventory SDKs with shared Smithy requests that preserve pagination and partial results.
- Serve the report viewer directly with Hyper and reduce build dependencies by embedding the
  existing tokenizer vocabulary.
- Use Reqwest for rule-bundle downloads and remove `ureq` from the workspace.
- Reduce scan allocations in inline-ignore indexing, chunk scanning, and finding conversion.
  Reuse language detection results across matching and reporting.
- Buffer file-backed TAR scans and reduce allocations when generating finding reports.
- Add an opt-in profile-guided macOS ARM64 release build with a 30 MB binary cap.
- Size-optimize Liquid filters, JWT and RSA validation, Docker image enumeration, and custom
  TOML rule parsing, and serve the report viewer over HTTP/1.1 only, as in 2.20.
- Ship smaller, package-specific third-party notices with shared license text. Prepare Python SDK
  1.7.1 and npm SDK 1.1.1.

### Fixed

- Preserve separate Confluence exports when page IDs sanitize to the same filename.
- Keep retired Grok, OpenRouter, Postman, and SendGrid Veles IDs working as selectors and exclusions.
- Honor `--allow-internal-ips`, `--enable-rule-internal-ips`, and `--enable-internal-ips-for`
  for HTTPS `CredentialUri` hostnames during `kingfisher validate`.
- Compute accurate 1-based UTF-16 start/end columns for SARIF findings when line-span
  computation falls back to raw byte offsets.
- Honor `--github-repo-type` filtering for `--github-user` repositories.
- Expand `~` paths and bracket IPv6 hosts when launching `kingfisher view`.
- Deduplicate `FindingsStore` origins by pool index and length-prefix BLAKE3 dedup keys.
- Honor `max_results == 0` in Teams and Postman connectors, enforce workspace result limits
  and cap `Retry-After` waits in Postman, apply network timeouts to Slack/Teams/Postman/GCS
  clients, replace blocking filesystem writes in async Teams/Confluence downloads with
  `tokio::fs`, and avoid leaking custom-endpoint S3 bucket names to public `s3.amazonaws.com`
  on `PermanentRedirect`.
- Include licenses and third-party attributions in PyPI CLI wheels and Docker images.
- Keep valid Bedrock results when entries lack identifiers, report AWS response parse failures,
  and classify SNS permission denials as restricted.
- Report the Safari fallback error when `kingfisher view` fails to open a browser on macOS.
- Restore PyPI wheel builds for older release tags and check notice changes in Node SDK CI.
- Avoid unnecessary Homebrew upgrades during macOS builds.

## [v2.20.0]

### Added

- Highlight the last recorded use and its source in blast-radius HTML reports, with
  [provider lookups and optional audit credentials](features/blast-radius.md#credential-activity-coverage).
- Add shared ECDH (P-256/P-384/X25519), ECDSA (P-256/P-384), AES-GCM,
  HKDF/PBKDF2-SHA256, Ed25519, secure random bytes and constant-time comparison
  helpers to Liquid rules and Kingfisher's Betterleaks expression runtime, plus
  SHA-384/SHA-512 hashing and SHA-512 HMAC support
  ([#587](https://github.com/mongodb/kingfisher/issues/587)). Existing custom YAML/TOML
  rules and SDK APIs remain compatible; no bundled detector migration is required.
- Bound cryptographic work per expression program and per Liquid request attempt,
  including repeated KDF salt and info processing. Checksum templates support
  SHA-384, SHA-512, and SHA-512 HMAC and warn on invalid syntax at load time. Fail HTTP
  headers applying new crypto filters on parse, render, or field-conversion errors.
  Accept PEM EC keys and bundles directly in Liquid crypto filters.
- Inspect crypto-template inputs without executing cryptography or mistaking local
  variables, unreachable branches, comments or string literals for new requirements.
- Document binary-safe encodings, supported key/signature formats, bounded KDF
  work and provider-validation safety, with equivalent complete Liquid/Expr
  [authentication scaffolds](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-scanner/examples/rules/cryptographic-auth.yml).
  The examples use only published test vectors and a fixed `.invalid` origin,
  and do not enable revocation.
- Add file-scoped pre-commit hooks that honor `--all-files`, `--files`, and runner
  filters. Existing hook IDs still scan the Git index ([#584](https://github.com/mongodb/kingfisher/issues/584)).
- Allow internal IPs for selected credential validators. Use `--enable-rule-internal-ips`
  to honor `allow_internal_ips: true` in trusted YAML rules or `--enable-internal-ips-for <GLOB>`
  to grant access by rule ID for either rule format. Both settings can be saved in project config
  for scans ([#582](https://github.com/mongodb/kingfisher/issues/582)).
  `revoke --fallbacks` also checks revocation destinations against these grants.
- Add `scan --preview` to show effective inputs, filters, selected rules, and internal-IP
  grants before fetching sources, running validation, or writing reports.

### Changed

- Prepare Python SDK 1.7.0 and npm SDK 1.1.0 with the shared custom-rule
  cryptographic helpers. Both releases preserve existing SDK APIs.
- Mark SARIF 2.1.0 as a stable, supported scan report format.
- Reuse indexed Git blob sizes in the content prepass and final scan to avoid repeat header lookups.
- Reuse a bounded set of inflated Git blobs in the final scan, along with any completed
  negative raw-match results from the prepass.
- Stream top-level TAR and ZIP archives during filesystem scans. Read TAR members directly from
  Git blob and nested archive bytes to reduce temporary disk I/O.
- Reuse opened files for size checks and buffer files up to 16 KiB once for PDF and ZIP
  detection and scanning. Speed up nested Git repository discovery with directory entries
  and parallel traversal of sibling subtrees.
- Skip short runs during shared Base64 candidate discovery and redundant BOM-less
  UTF-16/32 checks on nearly zero-filled input.

## [v2.19.1]

### Fixed

- Run the complete release gate and downstream publishers when optional recovery jobs are
  skipped, while still blocking publication after any required build fails, is cancelled, or skips.
- Exercise transitive GitHub Actions skip propagation in release-cohort regression tests,
  including main, CLI/SDK tags, registry no-ops, and metadata-only recovery.

### Changed

- Prepare CLI/application 2.19.1 with the changes staged for
  [v2.19.0](https://github.com/mongodb/kingfisher/blob/main/CHANGELOG.md#v2190). Preserve the
  original v2.19.0 tag, which did not publish release assets; library and SDK versions remain
  independent and unchanged.

## [v2.19.0]

### Changed

- Reduce Rust and Node dependency graphs with focused replacements and remove unused features.
- Replace deprecated `serde_yaml` with maintained `yaml_serde`; update retained dependencies
  and native SDK bindings while preserving existing YAML/TOML rules.
- Remove the optional native wizard (`wizard`/`gui`) and its GUI dependencies;
  use `kingfisher view` for visual report triage.
- Reuse Bollard for database test fixtures, preserving login helpers, TLS, and cleanup.
- Clone and update repositories natively with gitoxide; scans no longer need a Git executable.
  HTTPS uses Rustls with OS certificate trust. SSH uses the system `ssh`, falling back to
  Git for Windows' bundled `ssh.exe`. `KF_GIT_BINARY` and `KF_GIT_SSL_BACKEND` are ignored.
- Modernize Git, SQLite, and RSA dependencies; share AWS-LC for JWT while retaining
  verification-only support for legacy weak keys.
- Preserve the CLI 2.x TOON wire format, including safe dotted-key folding and array layouts.
- Keep CLI/application version 2.19.0; prepare core 2.0.0, rules 3.2.1, and scanner 4.0.0.
  Remaining CLI commands and Python/Node APIs are unchanged; Rust Git/Jira APIs require
  [migration](reference/library.md#dependency-modernization-migration).

### Fixed

- Always check for updates and download release assets anonymously, ignoring GitHub tokens.
- Keep OpenAI inventory working after endpoint denials; handle non-JSON errors and bound responses
  and service inventory page sizes without losing truncation notices or file-access severity.
- Bound ASAR index parsing and expanded paths, sized for large Electron apps, and charge
  extracted bytes against the archive size so overlapping member offsets cannot amplify memory
  while well-formed archives are never truncated.
- Skip expected Git discovery failures without hiding configuration or corruption errors.
- Fix Linux Python SDK curl configuration quoting and current-thread Docker fixture cleanup;
  honor all nonempty `DOCKER_TLS_VERIFY` values.
- Guard Node loader exports and package versions against drift; prune stale license overrides.
- Prevent CSS parser loops on misplaced or invalid `!important` markers.
- Keep checkouts whose paths differ only by case on case-insensitive filesystems, as `git clone`
  does, instead of discarding the clone; skip stale `SSL_CERT_FILE`/`SSL_CERT_DIR` locations
  while explicit Git CA settings still fail closed.
- Parse ASAR indexes into a typed tree so skipped metadata is never materialized, and keep
  rejecting overlapping ASAR member offsets under `--no-limits`.
- Emit 1-based SARIF region columns with an exclusive end column, as SARIF 2.1.0 requires.
- Require GitHub's published SHA-256 digest before self-updating, and verify it when building
  the release Docker image.
- Report truncated OpenAI project and per-project inventories; parse Jira changelog entries
  without an author and fetch every changelog page.
- Retry truncated and TLS-interrupted Vectorscan prebuilt downloads in CI, including bodies that
  end early without a read error.
- Report multi-line findings with their real SARIF end line, and convert SARIF columns to UTF-16
  code units for findings read directly from local files; keep tool rule order deterministic.
- Exit `kingfisher self-update` with status 1 when the release check or installation fails, and
  include the underlying cause in other replacement errors.
- Pass the SSH remote command as one argument, as Git does, so Git for Windows' `ssh.exe` keeps
  repository path quoting; accept `ssh.variant=auto`; report SSH's last stderr line in clone errors.
- Fail explicit Git CA settings that contain no PEM certificates, make them replace (not extend)
  platform trust as OpenSSL-backed Git does, and skip unreadable optional `SSL_CERT_DIR` entries.
- Skip GitHub App token setup for `ssh://` GitHub URLs, which cannot use tokens.
- Write local (`insteadOf` filesystem) fetches as one pack instead of loose objects.
- Reject any overlapping ASAR member offsets in strict extraction, charge best-effort extraction
  against the member payload rather than the whole archive, never copy part of a member, and
  ignore non-object index values as earlier releases did.
- Keep OpenAI inventories when the API returns new file purposes, job statuses, or roles; record a
  failed per-project inventory without skipping the project's remaining inventories; never apply
  the operator's `OPENAI_BASE_URL`, `OPENAI_ORG_ID`, or `OPENAI_PROJECT_ID` to scanned keys.
- Fail Jira changelog export on an empty page before the last page instead of truncating it.

## [v2.18.1]

### Fixed

- Retry transient Maturin downloads in Python SDK Linux builds and reject HTTP error pages.
- Avoid PowerShell 7 archive-extraction crashes when installing Node on Windows ARM64.

## [v2.18.0]

### Added

- Add [Kingfisher Workbench](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/kingfisher-workbench/README.md), a commented
  Node SDK showcase with working-tree and Git-history scans, live progress, redacted
  HTML reports, synthetic screenshots, and a loopback validation/revocation demo.
- Show live reportable finding occurrences during CLI scanning and validation without
  changing final report deduplication. Keep progress on interactive stderr only.

### Fixed

- Deduplicate third-party notices while retaining offline attribution, and avoid packaging
  duplicate SDK notices.
- Bound native/replay and filter working memory; reject cheap filter/dictionary failures
  before context or BPE work, materialize SDK captures lazily, and defer CLI Base64 discovery.
  Preserve full-input captures, match ordering, rejection filters, and conservative fallbacks.
- Align Betterleaks regex helpers with Go's character classes, case folding, whitespace and
  end anchors; bound anchored replay work, continuing with one linear pass once exhausted,
  and bound inline-ignore line probes.
- Finish or suspend terminal progress before stdout reports, keep PDF deduplication independent
  of progress, and preserve live totals through report generation.
- Apply Workbench exclusions relative to the selected root, count all skipped inputs, redact
  operational errors while still reporting local filesystem error codes, and restrict
  validation to explicitly selected original findings while preserving required helper
  context. Serialize live report snapshots, avoid copying input data for byte counts, and
  reject `--audit` outside a live revoke-enabled session.

### Changed

- Remove dynamic confidence upgrades/demotions across the CLI and SDKs; selection and findings
  use each rule's configured confidence. Legacy custom YAML/TOML confidence helpers remain inert.
- Include Betterleaks `generic-api-key` at static low confidence (503 bundled rules). Default
  medium-confidence CLI and SDK scans exclude it; opt in on the CLI with `--confidence low`.
  `generic-password` and `generic-username` remain excluded. Explicit rule selectors no longer
  bypass the threshold: an explicitly selected lower-confidence rule now errors before
  compilation, including alongside `--rule all`. Add `--confidence low` to opt in;
  `rules list` and `rules check` include all confidence levels by default and accept the flag.
- Add opt-in Node `Rules.load({ includeDependencies: true })` to retain transitive helpers
  below the requested confidence before compilation, and `Validator.validate(findings,
  { candidates })` to scope provider checks without discarding the original helper batch.
  Candidates are preflighted like `RevocationPlan.validate()`: incomplete inputs are skipped
  before any provider request. Add non-copying `ScanInput.byteLength`.
- Prepare rules 3.2.0, scanner 3.0.3 and Python SDK 1.6.3 for the shared-engine fixes.
  Rules uses a minor release for the newly deprecated effective-confidence helpers.
- Prepare the independently versioned Node SDK 1.0.0 stable release, with an expanded
  npm README, logo, runnable pipeline examples, showcase walkthrough and Apache 2.0
  package metadata; retain all bundled third-party licenses and notices.

## [v2.17.0]

### Added

- Add explicit, credential-scoped revocation for Notion OAuth, Resend, Twilio key SIDs,
  Vercel AI Gateway, GCP API keys, Anthropic ordinary keys, OpenAI project/admin keys,
  and GitHub App user-token reports. Owner-ID actions are operator-assisted: supply
  management credentials, IDs and exact full-token mappings via CLI `--var` or SDK
  globals; `env.get` does not read OS environment variables. Document unsupported
  families and accepted-versus-completed results with
  [first-party contracts](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/revocation-sources.md).
  Existing GitHub, Slack, Hugging Face and Vercel primary actions are unchanged.
- Add the native `kingfisher-secret-scanner` JavaScript/TypeScript SDK 0.1.0 as a
  preview of npm support, with typed subpaths for rules, scanning, local inputs,
  Git, validation, analysis and explicit revocation. Reuse the Rust engine and
  catalog, original credential snapshots and redacted reporting. See the
  [Node SDK guide](reference/javascript-bindings.md). The SDK supports CommonJS and ESM
  named/default imports on Node 22.13+, 24 and 26; bounded, cancellable
  regular-file reads; filesystem `onWarning` callbacks (unreadable roots still
  throw); and archive expansion that passes non-archives through unread.
- Add exact workspace-wide third-party notices generation and verification
  (`make notices`, `npm run check:notices`) across all features/targets, including
  normal/build dependencies and proc macros. Reject stale or incomplete Cargo
  attribution while preserving independent rule and Vectorscan notices.
- Include allowlisted identity metadata in successful AWS, Hugging Face, GitHub,
  GitLab, CircleCI, and Fastly validation responses. AWS includes the caller ARN,
  account ID, and user ID. Reuse existing validation evidence without additional
  requests or permission analysis; keep authentication tokens and other private
  evidence out of reports. Preserve GCP and Azure's existing identity metadata.

### Changed

- Refresh Betterleaks to v2.0.0-rc.7, adding structured Mapbox secret-token detection
  and updated Mapbox validation/scope analysis and Harness PAT/SAT identity analysis.
  The catalog now has 502 rules; all 22 selected Veles rules remain bundled.
- Prepare scanner 3.0.2 and Python SDK 1.6.2 for shared validation identity reporting
  and `Send` validation/revocation futures, without changing public signatures or
  high-level SDK result serialization. Strict budgeted archive behavior visibly
  tightens: malformed/unsafe TAR/ZIP/ASAR members and staging failures reject the
  whole root before returning any members. Legacy best-effort CLI defaults are unchanged.
- Prepare rules 3.1.0 with additive public literal expression-input discovery, exact
  Vectorscan pins, engine-aware compiled-cache identities, package documentation and
  regenerated bundle provenance; the catalog retains 42 revocation bindings.
- Pin Vectorscan binding/sys crates to published 0.1.4, adding MSVC x64/ARM64
  embedding support with a VS 2022 / MSVC 14.44 runtime baseline and updating
  compiled-rule cache build identities. Node Windows builds use checksum-verified
  Vectorscan MSVC archives without a local override. Existing GNU/LLVM CLI release
  targets are unchanged.
- Add protected, tag-only npm OIDC publishing with complete platform checks,
  native-package-first ordering, archive integrity checks and safe partial-release
  retries. Development manifests remain private and unchanged by release staging.
- Name the supported Kingfisher, Gitleaks and TruffleHog report imports in the
  report viewer's upload instructions.

### Fixed

- Evaluate upstream `fromBase64` finding filters with bounded UTF-8 decoding, preserving
  Mapbox payload checks and compatibility with existing custom YAML/TOML rules.
- Preserve both filtering and revocation for Heroku/Slack overlay entries, rejecting
  duplicate rule IDs. Limit Veles precedence filters to covered Git URLs,
  case-sensitive OpenRouter formats, and Heroku suffixes so unrelated Betterleaks
  findings are retained.
- Do not mistake IAM identity IDs in AWS validation responses for access keys when
  generating revocation commands. Keep validation status visible in response previews.
- Keep shared validation and AWS revocation futures `Send` for multithreaded async
  embedders without changing request ordering, retries or provider behavior.

## [v2.16.0]

### Added

- Embed five detection-only [connection-string password rules](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/kingfisher-rules.yml)
  by default in the CLI, `kingfisher-rules`, and Python SDK, including PostgreSQL/MySQL/MariaDB
  JDBC query passwords and SQL Server JDBC properties. The catalog now has 501 rules;
  broad generic Betterleaks rules remain excluded.
  [#558](https://github.com/mongodb/kingfisher/issues/558)

### Changed

- Refresh Betterleaks to v2.0.0-rc.5 with eight new Labelbox, NuGet, and Tailscale
  content detectors. Filename-only rules remain excluded;
  selected Veles rules are unchanged.
- Detect AWS access IDs without a nearby secret key; validation and revocation
  still require a matching secret.
- Refresh API-compatible Rust, Python, documentation, and CI dependencies, including
  Vectorscan 0.1.2, Rustls 0.23.46 for the four open Rustls security advisories,
  ZIP 9.1.3 for extraction security fixes, and BIP32 0.6.0 for updated key-derivation crypto.
  Prepare core 1.0.6 for updated dependency minimums; public Rust APIs remain unchanged.

### Fixed

- Detect each connection-string password when multiple connections share a source line,
  including Base64-encoded input, rather than skipping the first password.
- Keep GCS authentication and JWT validation on the same crypto backend after dependency
  updates, avoiding an uninitialized-provider panic while retaining legacy RSA verification.
- Parse local `let` declarations and expression sequences inside Betterleaks
  predicates, including rc.5's generic XML filters. Existing rules need no edits.
- Keep generated validation and revocation commands concise while preserving required
  component values and named captures, including AWS access-key revocation bindings.
  Omit AWS validation commands when the matching secret component is absent.
- Reject malformed private-key fixtures with short or numbered placeholder bodies, and
  stop private-key findings at their END marker without consuming nearby source or keys.
  Preserve real private keys pasted with `cat -n` or editor line-number prefixes.
- Reject PEM source wrappers without a plausibly encoded key payload using bounded
  structural checks shared by the CLI and SDKs, without matching placeholder or method names.
- Prepare rules/scanner 3.0.1 and Python SDK 1.6.1 for the shared private-key detection fix.
- Log PDF extraction failures and limits at DEBUG while continuing to scan raw bytes.
  Hide `lopdf` reader warnings and errors unless `--debug`/`--verbose` is enabled.
- Show finding details when clicking **Investigate** in the Overview's Investigation
  Queue, and restore page scrolling and focus when closing the dialog.

## [v2.15.0]

### Added

- Support Betterleaks v2 validation, analysis, and explicit revocation programs,
  including inheritance, custom path-only rules, keywords, specificity, and named
  component captures. Kingfisher YAML also accepts Expr source.
  [#562](https://github.com/mongodb/kingfisher/issues/562)
- Add `jwt_sign` to construct complete RS256 JWTs from JSON claims and PEM keys.
  [#552](https://github.com/mongodb/kingfisher/issues/552)
- Add offline, resource-bounded PDF page-text extraction for CLI file, Git-history,
  and archive scans alongside raw-byte scanning. Rust exposes PDF extraction APIs;
  Python users opt in with `expand_content(..., pdf=True)`. See
  [extraction scope, limits, and fallback behavior](usage/advanced.md#pdf-text-extraction).
- Add versioned blast-radius assessments with capability risk, authorization
  evidence, coverage limitations, and collection-time timestamps, separate from
  legacy severity. The report viewer provides an investigation-focused workspace
  with searchable policy, role, and resource evidence and system-aware themes.
- Include provider-issued repository IDs in Git metadata and TOON reports across
  supported SCMs, keeping fork findings distinct. Discovery reuses API metadata;
  explicit remote targets use best-effort, instance-scoped lookups. Local checkout
  scans remain offline. [#564](https://github.com/mongodb/kingfisher/issues/564)
- Add `KF_GITHUB_MAX_RETRY_WAIT_SECS` to configure how long scans wait through
  GitHub quota resets. [#560](https://github.com/mongodb/kingfisher/issues/560)

### Changed

- Add up to two opt-in HTTP fallback environments through `--fallbacks` (CLI),
  `http_fallbacks=True` (Python), or `.http_fallbacks(true)` (Rust). Validation and
  revocation logic reuse are independent, default to false, and require explicit
  replacement URLs; primary target URLs are never inherited. CLI
  `revoke --fallbacks` validates to select one environment, while SDK result-based
  revocation retains its validated snapshot. Mutations never fail over.
  **Behavior change:** legacy HTTP `request.url: [primary, secondary, ...]` lists
  now use only the primary by default; enabling fallbacks tries at most the primary
  and two alternatives. Existing YAML/TOML rule files still load without edits.
  [#553](https://github.com/mongodb/kingfisher/issues/553)
- **Behavior change:** apply `--max-file-size` (default **256 MB**) to Git-history
  blobs before reading their content. `--max-file-size 0` and `--no-limits` disable
  this size limit without disabling timeouts.
  [#567](https://github.com/mongodb/kingfisher/issues/567),
  [#568](https://github.com/mongodb/kingfisher/pull/568)
- **Behavior change:** HTTP revocation no longer follows redirects, including for
  legacy direct-primary rules. Anthropic, Terraform, and DigitalOcean access-map
  requests also refuse redirects; configure final canonical URLs instead.
- Prepare Python SDK **1.6.0** with explicit analysis and source-attribute scanning,
  and rules/scanner crates **3.0.0** for public Rust schema changes. Existing
  YAML/TOML rule files and Python APIs remain compatible; core uses the compatible **1.0.5** patch.
  Rust callers should follow the [3.0 migration guide](reference/library.md#migrating-to-rules-and-scanner-30).

### Improvements

- Correct crates.io release metadata for the packaged core regression tests and
  verify the regenerated rules-manifest hash during crates-only recovery. Verified
  metadata-only recovery does not require another Python SDK release.
- Reduce malformed-container and recognized-placeholder false positives with
  conservative, bounded offline private-key checks shared by the CLI and SDKs.
  These checks do not establish cryptographic or live validity. See the
  [private-key filter scope](rules/overview.md#betterleaks-v2-programs).
- Improve Git file links for punctuation, spaces, Unicode, and literal backslashes
  while preserving directory separators and line anchors.
  [#565](https://github.com/mongodb/kingfisher/issues/565),
  [#566](https://github.com/mongodb/kingfisher/pull/566)
- Strip clone credentials from reported Git remote URLs and redact OAuth2
  service-authentication credentials from rule-inspection output.

## [v2.14.0]
- Prepare Python SDK `kingfisher-secret-scanner` 1.5.0 so the pending shared Rust and Python changes are not skipped as the already-published 1.4.0 release. The Python API remains compatible.
- Add independent `make release crates` and `make release kingfisher-secret-scanner` commands. Infer committed package versions, reject immutable-version conflicts and invalid release contexts before dispatch, and retain verified-artifact publication guards. SDK runtime changes without a required version bump fail before wheel builds.
- Cache GitHub App installation tokens across workers, coordinate refresh before expiry, and retry rate-limited exchanges with shared failure cooldowns. [#556](https://github.com/mongodb/kingfisher/issues/556)
- Improved `rules check` to verify `negative_examples` and apply scan-time capture selection, entropy, safe-list, pattern requirements, checksums, and rule filters to both positive and negative examples. Positive examples rejected only by `ignore_if_contains` remain warnings (errors with `--warnings-as-errors`) for compatibility with runtime filtering; independent entropy, safe-list, checksum, and rule-filter failures remain errors. [#555](https://github.com/mongodb/kingfisher/issues/555)
- Fixed Rust/Python scanning to enforce YAML pattern requirements for raw and Base64 candidates; added offline `luhn_valid` and `iban_valid` Liquid checksum filters. [#554](https://github.com/mongodb/kingfisher/issues/554)
- Aligned SDK rule execution with the CLI: added typed URI syntax checks, compact full-match component context, shared bounded candidate verification and per-batch validation request grouping. Python preserves finding locations and serialization; Rust exposes additive context APIs. No-options context scans isolate raw and decoded-buffer components; explicit detection options retain their selected matching policy.
- Rust source API migration only — existing rule files require no changes: prepared `kingfisher-rules` 2.0.0 and `kingfisher-scanner` 2.0.0 for the exhaustive `HttpValidation.auth` field and public rules types/re-exports. OAuth2 service authentication is opt-in; existing Kingfisher YAML and Betterleaks TOML rules continue to load without an `auth` block or OAuth2 credentials. Only Rust code constructing `HttpValidation` struct literals needs `auth: None`, or `Some(Box::new(HttpValidationAuth { oauth2: config }))` with `OAuth2Config`/`OAuth2PasswordCredentials`; Rust scanner consumers must use rules 2.x types. The crates.io packages use core 1.0.4 for the Unicode-decoding fast path already shipped in the CLI; CLI 2.14.0 and Python SDK 1.4.0 are unchanged, with no Python API major break. See the [Rust migration guide](reference/library.md#migrating-to-rules-and-scanner-20).
- Memoize only definitive active/inactive validation results within a batch, keyed by rule and resolved inputs; inconclusive failures and cancellation remain retryable, and shrinking candidate-attempt budgets do not duplicate successful checks.
- Sped up large Git history scans with candidate-first metadata, subtree pruning and exact ancestor summaries, preserving commit/path attribution without persisting scan data between runs.
- Reduced memory and decoding overhead with compact indexes, copy-on-write ancestry bitmaps, per-worker Git caches and SIMD Unicode checks.
- Losslessly packed the tokenizer vocabulary and prioritized scan throughput with release `opt-level = 3` (previously `"s"`); cold-crate size-focused overrides remain.
- Corrected pairing-budget diagnostics when dependency candidate lists are capped.

- Added `rsa_sha256` Liquid signing for RS256 JWT validation with PKCS#1/PKCS#8 PEM keys. [#552](https://github.com/mongodb/kingfisher/issues/552)
- Added Azure Blob Storage scanning with SAS, account-key, Entra-token, and anonymous authentication.
- Added shared path/extension selection across files, Git sources, and archive members; S3, GCS, Azure Blob, and Hugging Face storage scans filter before downloading and support resumable listings and incremental caching with complete reports.
- Made storage page checkpoints append-only with end-of-scan compaction; retry changed Azure/GCS objects with current version identities and skip deleted objects with warnings.
- Enforced S3/GCS/Azure Blob download caps while streaming and honored Azure timeout controls; improved per-object failure handling without marking failed pages complete. Isolated cache entries by endpoint/selection policy and removed stale, orphaned and abandoned temporary objects safely.
- Preserved literal `!` in source/archive-member paths, rejected empty path prefixes and retained nonempty slash-suffixed storage objects. Skip malformed Hugging Face entries without losing valid files, reject unsafe/repeated pagination links and bound Confluence pagination without visible progress.
- Preserved repository links, commit IDs and file paths with `--commit-metadata=false` while hiding author, committer and date details.
- Added OAuth2 password-grant authentication for custom HTTP validators, with environment-backed credentials, token reuse/refresh, failure cooldowns, and fixed-origin delivery. HTTPS token/verifier requests retain strict TLS and environment proxy/`NO_PROXY` handling; explicitly allowed loopback plain-HTTP token/verifier requests connect directly without proxies. Redirects stay disabled for both; other validators' TLS/proxy policies are unchanged.
- Added Jira access checks and project exclusions; hardened Jira/Confluence rate-limit handling, pagination, and API context paths. Expanded target/authentication examples in the README and guides.
- **Jira migration:** API requests no longer follow redirects, including same-origin redirects. Reverse-proxy installations must pass the final canonical `--url`, including any context path such as `/jira`.
- Retry transient GitHub API failures and rate limits with bounded backoff and server-provided cooldowns. [#551](https://github.com/mongodb/kingfisher/issues/551)
- **Behavior change:** `--no-limits` lifts content caps and preserves timeouts; add `--no-timeouts` to disable scan operation deadlines. Bound SMTP cleanup and SQLite lock waits. [#524](https://github.com/mongodb/kingfisher/issues/524)

## [v2.13.0]

- Refreshed workspace Cargo dependencies to compatible releases.
- Added bounded, read-only Amazon Bedrock discovery to AWS blast-radius mapping: regional foundation-model and inference-profile visibility, per-model authorization/entitlement/agreement/region availability sampled across providers, and explicit partial-permission, timeout, and coverage limits. JSON and both HTML viewers retain region/model context without invoking or enabling models; the standalone graph uses model IDs as labels with full ARNs in the details.

- Fixed crates.io publication by bumping `kingfisher-rules` to 1.2.1 for the regex confirmation changes shipped in v2.12.0 and updating the CLI and scanner dependency requirements. The unchanged core remains at 1.0.3, and the unpublished scanner release remains at 1.4.0.
- Fixed rejection of GitHub usernames ending in `-` for `--user` and `--user-file`. [#547](https://github.com/mongodb/kingfisher/issues/547)
- Fixed startup segfaults in dynamically linked Linux builds, including nixpkgs with glibc 2.44, by disabling mimalloc's native allocator overrides while retaining it for Rust allocations. Added a regression test for `free(NULL)` before process initialization. [#549](https://github.com/mongodb/kingfisher/issues/549)

## [v2.12.0]

- Avoided redundant regex confirmation widening in the CLI and SDK while preserving matches when iterator alignment shifts. [#545](https://github.com/mongodb/kingfisher/pull/545)
- Fixed prepared validation outcome parity, preserved scan state during credential preparation, and retained completed revocation evidence across cancellation.
- Preserved per-rule revocation results after failures; HTTP revocation now defaults to no retries and retries HTTP 429 only on read-only lookup steps. Custom mutations are never retried, and mutating 429 responses have unknown outcomes. AWS IAM mutations retry definitive throttling without repeating ambiguous failures.
- Removed secret-bearing URLs from CLI HTTP revocation errors and capped Docker API export downloads before writing excess bytes to disk, preserving explicit unlimited mode.
- Isolated the Docker CLI test fixture from system executables on Windows.
- Fixed Docker host precedence, surfaced local image export failures, preserved files named `layer.tar`, and isolated image output directories without deleting existing caller files.
- Fixed Python source-package fixtures and Windows Docker test executables, preserved the stable Rust credential URI API, and distinguished revocation failures before mutation from unknown submitted outcomes.
- Enforced release tag ancestry, matching changelog notes and existing release commit identity; SDK publish retries now upload missing PyPI distributions.

- Added local image scanning through the Docker Engine API via Bollard, with active-context support, Docker CLI/OCI fallbacks, and cleanup of failed local attempts.
- Added SMTP credential validation through STARTTLS or implicit TLS without sending email, including credential URIs, a separate-field custom rule example, common-port fallback, and distinct accepted, rejected, and inconclusive outcomes. [#544](https://github.com/mongodb/kingfisher/issues/544)
- Added offline Python revocation preparation with exact rule IDs/names or deterministic provider families, explicit candidate validation and advisory-only typo suggestions.
- Added source-text/file revocation preparation, structured missing-input diagnostics, and explicit batch revocation with complete-input deduplication and retained interruption outcomes.
- Documented custom YAML revocation actions in the Python SDK and added custom catalog options to the preparation and batch examples.
- Added resolved credential inputs and result-based Python revocation, automatically reusing validated AWS pairs and other supporting values.
- Fixed slow scans with dense newline-separated findings for eligible unbounded regex rules, including Auth0 domains and eBay client IDs, without changing findings. [#537](https://github.com/mongodb/kingfisher/issues/537)
- Made AWS access-key revocation safer and more reliable by resolving the IAM username explicitly, rejecting temporary `ASIA` credentials, and reporting indeterminate mutation outcomes as unknown.
- Added opt-in AWS responder credentials through a named profile or the default credential chain, explicit target usernames and regions, and explicit `deactivate` or `delete` actions; deletion is never an automatic fallback.
- Released `kingfisher-scanner` 1.4.0 with the structured AWS revocation options and outcome API.
- Bumped the Python SDK to 1.4.0 for the new validation and revocation workflows and SMTP support.

## [v2.11.1]

- Fixed RPM upgrade file conflicts by restoring the `kingfisher` package name and replacing misnamed packages.
- Added Linux package metadata checks and Amazon Linux 2023 upgrade tests for x64 and ARM64.

## [v2.11.0]

- Handled malformed Git tree modes without panics, guarded staged tree ancestry, normalized legacy index modes, and avoided revisiting reachable commits when including unreachable objects.
- Propagated strict archive member errors, removed partial ZIP/TAR files, preserved TAR/ZIP bytes when no output directory is supplied, and bounded best-effort SQLite schema listing with skipped-table warnings.
- Pruned stale compiled-cache temporary files, preserved existing entries when replacement fails, reported cache rejection reasons once per process, and bound line-filter cache keys to source identity without cloning patterns on hits.
- Validated Python archive/content options eagerly, excluded case variants of `.git`, rejected unrepresentable Git hour bounds, and clarified extraction budgets and format-specific entry accounting.
- Preserved separately encoded secrets in nested Base64 siblings by scoping CLI and SDK containment checks to each decoded buffer.

- Refreshed the Betterleaks catalog to [v2.0.0-rc.1](https://github.com/betterleaks/betterleaks/tree/b3b4cbb586c964701f78bbfb6bc2129ced99bed3),
  adding Bitbucket Data Center HTTP access tokens, Cloudflare `cfut_`/`cfat_` tokens and their
  account-ID helper, and fixing Tableau personal access tokens beginning with `+` or `/`.
  The legacy Cloudflare rule is now `betterleaks.cloudflare-api-key.1`; the family selector
  continues to cover both formats. Updated expression-helper support preserves upstream
  validation checks. Built-in coverage is now 488 rules (462 Betterleaks and 26 Veles),
  with 255 supporting validation. Regenerated the bundle, provenance, source archive, and docs.
- Preserved every repeated TAR member during extraction and made SDK compressed-stream budget exhaustion fail before returning partial archive members.
- Reused compiled rule caches across compatible deployments with exact engine build identity and automatic recompilation on native CPU/version rejection. [#538](https://github.com/mongodb/kingfisher/issues/538)
- Enabled Python SDK caching by default with `Rules(cache_dir=...)` and `Rules(cache=False)` controls.
- Fixed SDK lazy-span scan slowdowns (up to 50× faster) without changing findings. [#536](https://github.com/mongodb/kingfisher/issues/536)
- Fixed dense-finding scan slowdowns in regex confirmation, catalog/component matching, URI overlap, and inline-ignore checks. [#537](https://github.com/mongodb/kingfisher/issues/537)
- Improved dense scans with long lines, chained components, Base64 URIs, and HTML/CSS; fixed inconsistent source locations.
- Added regression benchmarks: up to 144× faster SDK and 74× faster CLI on the issue reproducer, with unchanged finding counts and comparable or improved repository and Git-history scan times.
- Added composable Python filesystem and Git-history enumeration through `ScanInput`, `filesystem()`, `git_history()`, and `Scanner.scan_inputs()`. Callers can supply their own Python iterators or use native enumeration without changing existing SDK signatures or behavior.
- Added explicit Python archive expansion with shared CLI extractors, nested-depth and per-root budgets, cooperative controls, and source/Git metadata retained with each findings group.
- Added commented Python examples for filesystem enumeration, native versus Python-managed Git history, and archive scanning from files or bytes; documented composition, limits, and validation grouping.
- Preserved invalid UTF-8 secrets during HTML/CSS context filtering in the CLI and SDK.
- Added opt-in Python `DetectionScanner` and Rust detection options for shared CLI confirmation/component-window semantics, credential-URI fallback and secret containment suppression, bounded two-level Base64 decoding, inline-ignore and HTML/CSS context filtering. Existing SDK signatures and defaults remain unchanged.
- Isolated new CLI helper APIs behind explicitly unstable features, kept optimized confirmation state opaque, and preserved exhaustive matches of the existing embedding confirmation enum.
- Added CLI/SDK parity, nested Base64 limit, full-match component-anchor, and context-phase interruption regressions; interrupted scans return no partial findings or dedup commits.
- Added composable `expand_content()` for shared SQLite SQL and Python bytecode string extraction from files, historical blobs and archive members, with source provenance, per-input budgets and controls retained.
- Added native `git_inputs()` with `GitScope` history baselines, inclusive branch roots, time windows, snapshots, net diffs, staged index content and unreachable object coverage; `GitInput` retains multiple scoped occurrences, author/committer identities and times, parents and messages without modifying repositories.
- Added commented detection, SQLite/bytecode and Git-scope examples, contract/regression tests and updated SDK/Rust documentation.
- Added frozen Python `DetectionPolicy` configuration, direct native finding properties and structured result conversion, and scanning of borrowed Python bytes.
- Improved dense multiline credential scanning by reusing confirmed matches while preserving capture values and offsets.
- Shared native Git scope enumeration with the Rust library, skipped unchanged subtrees, shared commit metadata, and added blob/preparation limits, non-UTF-8 path provenance and explicit missing-object handling.
- Enforced nested extraction budgets while writing, hardened SQLite parsing, supported temporary-directory selection and reported malformed-content fallback diagnostics. Corrected Python 3.11+ marshal code-object parsing and handled Python 3.14 slice constants.
- Added cancellable validation/revocation batch deadlines, Ctrl-C handling and safe revocation error categories.
- Hardened compiled cache ownership/permissions and payload integrity, removed the shared temporary fallback, and preserved exact native engine build identity.
- Bumped `kingfisher-core` to 1.0.3, `kingfisher-rules` to 1.2.0 and `kingfisher-scanner` and Python SDK to 1.3.0.

## [v2.10.0]

- Fixed Windows Git timeout cleanup and long-path support; added `KF_GIT_BINARY`, `KF_GIT_SSL_BACKEND`, and Git for Windows CI coverage.
- Pinned builds to Rust 1.99.0 and fuzzing to `nightly-2026-10-02`; added latest-stable CI coverage. Minimum Rust is now 1.99.
- Simplified Unicode decoding and resolved Rust 1.99 Clippy warnings.
- Consolidated native scanner pooling and split application internals into private modules while preserving public APIs.
- Added Clippy and API documentation checks to CI; fixed Windows test runtime setup and flaky fixtures.
- Corrected source comments, API documentation, and CLI help; removed obsolete annotations.
- Prepared `kingfisher-core` 1.0.2, `kingfisher-rules` 1.1.0, `kingfisher-scanner` 1.2.0, and Python SDK 1.1.0 for the toolchain, matching, and embedding updates.
- Documented version-specific release verification, linked it from the README, and added a maintainer runbook for tag-based publishing. [#531](https://github.com/mongodb/kingfisher/issues/531)
- Fixed repeated-candidate scan slowdowns in the SDK and CLI while preserving regex match semantics. [#532](https://github.com/mongodb/kingfisher/issues/532)
- Reduced span-tracking costs and filter input copying.
- Replaced Git subprocesses with `gix` for faster repository audit metadata.
- Added optional cooperative scan timeouts and cancellation to the Rust and Python SDKs.
- Added Python rule-detail inspection and a Rust embedding example for regexes, filters, dependencies, validation and revocation definitions.
- Expanded Python examples and documentation for directory scans, filtering, validation, deduplication, and cancellation.

## [v2.9.1]
- Updated PyO3 to 0.29.3 to fix Python binding memory-safety and thread-safety advisories.
- Fixed crates.io packaging and bumped `kingfisher-core` to 1.0.1.
- Enabled Python SDK publishing on merges to `main`, preserving every pending release.
- Added Rust and Python homepage quick starts and clarified the open-source revocation comparison.

## [v2.9.0]
- Fixed the validation-phase message to appear when credential validation begins.
- Reduced scan CPU use in Base64 and Unicode detection without changing scan results.
- **Library behavior change:** validation `timeout(Duration::ZERO)` and `max_response_bytes(0)` now disable their respective limits instead of returning a build error.
- Added `--no-limits` for unlimited scan budgets and timeouts. **Behavior change:** `--extraction-depth 0` disables the archive depth limit; use `--no-extract-archives` to disable extraction. [#524](https://github.com/mongodb/kingfisher/issues/524)
- GitHub user/org and GitLab user/group scans now overlap discovery, cloning, and scanning; added `--user-file` for both providers. **Behavior change:** clone limits select the first unique repositories discovered per provider in API order; explicit Git URLs and added wiki URLs are not counted. [#525](https://github.com/mongodb/kingfisher/issues/525)
- Added `--since-hours N` for recent Git history scans. **Behavior change:** `--since-commit` now scans all refs by default; use `--branch HEAD` to retain the previous scope. `--branch` restricts either scan. [#526](https://github.com/mongodb/kingfisher/issues/526)

## [v2.8.0]
- **Behavior change:** `--since-commit` now scans full commit ranges by default, catching secrets later deleted. Use `--git-history none` for net-diff scanning. [#518](https://github.com/mongodb/kingfisher/issues/518)
- Added Git author name and email alongside committer information in finding metadata. [#519](https://github.com/mongodb/kingfisher/issues/519)
- Improved `--branch` scan performance by avoiding per-commit Git index setup.
- Branch-only remote scans now fetch just the selected branch and keep branch-specific clones separate from full-repository clones. [#514](https://github.com/mongodb/kingfisher/issues/514)
- Added the optional native `wizard` (`gui`) for configuring scans, tracking progress, and inspecting JSON/JSONL or SARIF reports with filters, exports, and Git provenance.
- Added independent report tabs and native Kingfisher desktop icons for macOS, Linux, and Windows.
- Improved wizard readability with comma-separated counts, compact column controls, clickable commit links, and a **Local Web Viewer** action that preserves imported reports.
- **Library behavior changes:** `ScannerConfig::enable_dedup` now defaults to `false` (previously `true`). Opt-in deduplication keys on both blob ID and source path, preserving identical content at different paths. Betterleaks filter evaluation errors now fail the scan call instead of silently keeping the finding.
- Stabilized the 1.0.0 embedding APIs for `kingfisher-core`, `kingfisher-rules`, and `kingfisher-scanner`, with runnable examples and version-aware crates.io publishing for all crates, including `kingfisher-bin`.
- Switched to the published `kingfisher-vectorscan` crate and its checksum-verified prebuilt archives, removing the local Vectorscan CMake build on supported targets. Windows builds use GNU/LLVM MinGW; MSVC is unsupported.
- Replaced the temporary MongoDB driver Git pin with crates.io 3.8.0, retaining SRV validation and the Hickory 0.26 DNS fix.
- Fixed scan-time validation requests to send a User-Agent, preventing services such as GitHub from rejecting them. Thanks @wingc-canva. [#512](https://github.com/mongodb/kingfisher/pull/512)

## [v2.7.0]
- Added opt-in bounded verification for ambiguous credential components, with ranked candidates for AWS, BrowserStack, ClickHouse Cloud, MongoDB Atlas, PlanetScale, Razorpay, and Wiz.
- Kept unresolved pairings inconclusive: searches try at most 16 combinations within 30 seconds, and only authoritative validation success selects a pair. Candidate verification requires supported fixed destinations, disables HTTP redirects, and keeps unselected secrets out of reports.

## [v2.6.0]
- Added opt-in GitHub gist scanning [#508](https://github.com/mongodb/kingfisher/issues/508), plus GitLab and Bitbucket Cloud snippet scanning, with full Git history.
- Reduced peak scan memory: findings now deduplicate on exact cryptographic digests alone (the Bloom prefilter and its dependency were removed), the Git object index stores each object ID once, and raw matcher bookkeeping was slimmed.
- Added opt-in `--disk-offload` to reduce accumulated finding memory across repositories; it falls back to memory with a warning when temporary storage fills up.
- Fixed HTML report validation filters to match displayed states, including assumed-valid, invalid-material, and skipped-canary findings.

## [v2.5.0]
- **Behavior change:** `scan --branch <ref>` now scans all reachable history by default, finding secrets deleted in later commits, including merged history. Use `--git-history none` to retain snapshot-only scanning; explicit diff options keep their existing scope. Full-history scans may need more time and memory, and history enumeration shares the repository’s `--git-repo-timeout` budget. [#503](https://github.com/mongodb/kingfisher/issues/503)

## [v2.4.0]
- Fixed scans missing secrets in UTF-16 and UTF-32 files, including little-/big-endian files with or without a BOM.
- Hardened the HTML report viewer with safer imported-data rendering, restricted external links, and a tighter browser security policy.

## [v2.3.0]
- Improved report filtering, grouped selection, command copying, and finding details in the local viewer and standalone HTML reports.
- Fixed probabilistic deduplication dropping unique findings by confirming duplicates with exact keys.
- Recorded terminal scan coverage for streamed non-Git inputs, including Docker images.
- Pinned release Docker images to the requested release version.
- Limited the pretty report's `REPOSITORY COVERAGE` section to scans that request `--audit-log`.
- Fixed `--no-dedup` scans to reuse validation results across duplicate findings and parallel scan phases.
- Fixed dependent-secret validation stalls and duplicate provider requests caused by concurrent waiters.
- Added overlay-derived bare detection for contextual Betterleaks API-key rules (DeepSeek, Kimi, ZAI, and Voyage AI).
- Fixed CredentialUri TLS-mode handling, dependency-aware deduplication, and ambiguous dependency pairing so validation does not guess an endpoint. [#500](https://github.com/mongodb/kingfisher/issues/500)
- Reused dependent validation when credential and dependency values match across source locations.
- Made direct validation reject ambiguous short rule selectors instead of trying an unintended rule. [#500](https://github.com/mongodb/kingfisher/issues/500)

## [v2.2.0]
- Added repository coverage manifests and incremental `--audit-log` JSONL events, including
  discovery, fetch, scan outcome, Git scope, and per-repository scan statistics.
- Added read-only Google API-key blast-radius probes for Identity Toolkit, Generative Language,
  Translation, and YouTube services.
- Updated Cargo dependencies, including AWS SDK, Git, TLS, and runtime libraries.
- Explicitly enabled HTTP/2 for outbound validation requests to improve connection reuse and multiplexing.
- Refreshed the pinned Betterleaks catalog to commit
  [`95237cf`](https://github.com/betterleaks/betterleaks/blob/95237cf8eb4d8e9f67409595b245e674832992cf/config/betterleaks.toml),
  adding the Voyage AI API-key detector. Built-in coverage is now 485 rules (459 Betterleaks and
  26 Veles), with 246 rules supporting validation. The OSV-SCALIBR Veles audit found no new secret
  detectors since the existing pinned revision.

## [v2.1.0]
- Added GitHub App authentication for GitHub organization scans. Configure
  `KF_GITHUB_APP_ID`, `KF_GITHUB_APP_INSTALLATION_ID`, and either
  `KF_GITHUB_APP_PRIVATE_KEY` or `KF_GITHUB_APP_PRIVATE_KEY_PATH` to let Kingfisher
  sign short-lived App JWTs and mint a fresh installation token immediately before
  each repository clone, allowing scans to run beyond GitHub's one-hour installation-token
  lifetime. A complete App configuration takes precedence over `KF_GITHUB_TOKEN`, which
  continues to support personal access tokens and pre-minted installation tokens. [#488](https://github.com/mongodb/kingfisher/issues/488)
- Further improved read-only AWS and GCP blast-radius role-impact analysis, included by default. AWS maps
  direct and one-hop assumable IAM roles; GCP maps impersonatable service accounts, inherited
  roles, and hierarchy scopes. Reachable roles and their policy grants are preserved in JSON,
  TOON, SARIF, and HTML reports/viewers.
- Added direct single-finding blast-radius mapping with `kingfisher blast-radius --rule <RULE> <SECRET>`, including stdin and component variables. Exposed `Blast Radius Cmd` in all report formats, aligned pretty output labels, and documented JSON/`jq` command extraction in the defender workflow.
- Added HTTPS Basic Auth validation for Betterleaks' `generic-credential-uri` rule. Kingfisher
  sends credentials only after an unauthenticated request receives an explicit Basic challenge;
  plaintext HTTP and endpoints without authoritative authentication evidence remain inconclusive.

## [v2.0.0]
- Added Kingfisher-side typed validation for Betterleaks' `generic-credential-uri` rule without
  changing its detector: PostgreSQL, MySQL/MariaDB, and MongoDB URI captures now use the
  corresponding live validator and feed validated credentials into blast-radius mapping, while
  unsupported URI schemes remain detected with validation not attempted. JDBC strings containing
  a credential-bearing PostgreSQL/MySQL URI are handled through that inner URI, and direct
  `CredentialUri` validation also dispatches supported `jdbc:` inputs.
- Removed the Veles Paystack, PyPI, and Square OAuth application-secret adapters. PyPI upload-token and Square access-token detection remain covered by Betterleaks; Paystack and Square OAuth application-secret built-in coverage are no longer included.
- **Security:** the MongoDB, MySQL, Postgres, and JDBC validators now enforce the same SSRF gate as the HTTP/gRPC/JWT validators. Previously they only rejected loopback/unspecified hosts, so a crafted connection string in scanned content could make Kingfisher open TCP connections to RFC1918, link-local (including `169.254.169.254`), CGNAT, and other non-public addresses, turning the scan report into an internal-network reachability oracle. Every host in a Postgres multi-host URL and every MongoDB seed — including hosts resolved via `mongodb+srv://` SRV records — is now checked, and blocked targets report a constant message instead of the driver's connection error. Use `--allow-internal-ips` to opt back in.
- **Breaking (library):** `validate_mongodb`, `validate_mysql`, `validate_postgres`, and `validate_jdbc` take an additional `allow_internal_ips: bool` argument.
- Restored per-rule `tls_mode` for built-in rules. The imported-rule capability overlay now accepts `tls_mode: strict | lax | off`, and `betterleaks.mongodb-connection-string` and `betterleaks.jwt` declare `lax` so self-managed clusters and self-hosted IdPs presenting private-CA or self-signed certificates validate again. This remains opt-in on both sides: it takes effect only when the operator also runs `--tls-mode lax` (or `--tls-mode off`). The build rejects an unknown `tls_mode` value, or a `tls_mode` on a rule with no validator.
- Kingfisher 1.x rule selectors keep working. `--rule`, `--exclude-rule`, and `rules.disabled` entries naming `kingfisher.*` IDs now resolve to their 2.x replacements through a new alias table, with a one-time deprecation warning naming the selector to migrate to, instead of failing the scan. Exact `kingfisher.*` IDs still win when the 1.x catalog is loaded via `--rules-path`, and an unknown `kingfisher.*` selector is still an error.
- Added a rule-coverage drift guard. `crates/kingfisher-rules/data/legacy-rule-aliases.yml` maps
  migrated Kingfisher 1.x families with known 2.x replacements, and a test asserts each alias target
  still resolves against the built-in catalog, so an upstream release that drops a replacement fails
  the build instead of silently breaking that compatibility path.
- Restored scan-time access mapping for validated Veles rules (Slack app-level/config tokens, DigitalOcean, SendGrid), which previously reached the rule-ID dispatch and matched nothing.
- **Breaking:** moved the candidate detector catalog to the Betterleaks rule format, with selected
  Veles detectors filling gaps, giving the community a well-designed shared format and a common
  place to develop generally useful rules.
- Kingfisher now fetches and parses the Betterleaks catalog and selected Veles source files at build
  time; the Kingfisher rule format (YAML) remains supported for custom rules.
- Preserved Kingfisher's engine capabilities around validation, blast-radius mapping, and credential revocation while allowing us to focus investment on scan performance, integrations, and analysis workflows.
- All rules now use Vectorscan candidate detection, eliminating unconditional whole-blob regex fallbacks for Betterleaks' large generic credential patterns; Betterleaks path and finding-filter regex helpers are also compiled once with Vectorscan instead of being rebuilt per path or finding.

## [v1.113.0]
- Added repository-aware v2 baselines with safe multi-repository updates, atomic writes, and automatic migration while retaining legacy baseline compatibility.
- Added configurable webhook finding filters, empty-alert suppression, dry-run previews, and access-map impact summaries.
- **Breaking:** the alert payload field `summary.filtered_total` was removed; read `summary.total` (now always the per-sink filtered count) and the new `summary.unfiltered_total` for the whole-scan count.
- **Breaking (library):** `FindingsStore::access_map_results`/`set_access_map_results` and `AccessMapCollector::into_requests` are no longer public.
- Added Qwen, Solana, and Starknet detection rules, plus Databricks OAuth client-secret and Kubernetes ServiceAccount token rules.
- Tightened MongoDB Atlas API key detection and stopped the Databricks workspace-host rule from matching `azurewebsites.net`.
- Fixed Google API-key attribution and validation, including YouTube handling and documented Gemini header authentication; added Google Chat webhook detection and authoritative rule provenance.
- Removed the duplicate Google OAuth rule and clarified Firebase FCM legacy server-key detection and documentation.
- Refreshed built-in rule and revocation coverage documentation.

## [v1.112.0]
- Added offline Ethereum key/BIP-39 detection with explicit local-validation outcomes, inspired by [#468](https://github.com/mongodb/kingfisher/pull/468) from @audityourcontracts.
- Hardened validation caching and panic handling to avoid secret exposure.
- Fixed remote Git URL scans hanging with `--jobs 1`. [#469](https://github.com/mongodb/kingfisher/issues/469)

## [v1.111.0]
- Reduced Git scan metadata memory usage by interning repeated committer names and email addresses.
- Reduced peak memory during large scans by bounding Git delta caches per worker and streaming matcher chunks; `--jobs` now controls the scanner worker pool.
- Added first-class validation outcomes and `--validation-filter actionable`, allowing active credentials and high-confidence assumed-valid secrets such as private keys to remain visible together without labeling assumed findings active. `--only-valid` remains strict active filtering. Thanks @wing-cheng. [#440](https://github.com/mongodb/kingfisher/issues/440)
- Expanded GCP coverage with validated generic and Express Mode API keys, GCS HMAC key pairs, and Application Default Credentials, drawing on Veles and Betterleaks.
- Hardened GCP validation with Google-only OAuth endpoints, read-only multi-API key probes, and concise responses that avoid exposing minted access tokens or bucket metadata.
- Fixed alert webhooks reporting a temporary stdin file instead of an explicitly requested non-path scan target in non-interactive runs. [#452](https://github.com/mongodb/kingfisher/issues/452)
- Fixed `kingfisher scan - <path>` discarding the sibling paths when staging stdin; stdin now replaces only the `-` placeholder.
- Fixed direct validation for Atlassian API keys using the documented Organizations API. [#461](https://github.com/mongodb/kingfisher/issues/461)
- Fixed self-hosted Bitbucket scans to recognize `http`-labeled HTTPS clone links instead of falling back to SSH. [#462](https://github.com/mongodb/kingfisher/issues/462)
- Added Jira Cloud and Confluence Cloud scanning improvements, including complete pagination, full issue descriptions, and `--all` support. Thanks @Safenein. [#460](https://github.com/mongodb/kingfisher/pull/460)
- Renamed "Access Map" to "Blast Radius" throughout the CLI, HTML and pretty reporters, the standalone and report viewers, and documentation; `--blast-radius` is now the primary flag, while the `--access-map` alias and `access_map` JSON field names remain unchanged for backwards compatibility.

## [v1.110.0]
- Added 37 Titus-derived rules plus a DeviantArt OAuth client-ID helper, covering network-device configurations, hard-coded database connections, Windows artifacts, Maven credentials, and provider-specific formats. Added vendor-documented YAML validation for DeviantArt client secrets, Intra42 prefixed credentials, LaunchDarkly client-side IDs, and Mattermost webhooks and personal access tokens. Built-in coverage is now 1,051 rules (914 standalone detectors + 137 dependent rules), with 516 standalone detectors supporting live validation.
- Fixed hidden helper findings being omitted from reports while retained in summaries; `--include-hidden-findings` exposes them for diagnostics. [#448](https://github.com/mongodb/kingfisher/issues/448) [#449](https://github.com/mongodb/kingfisher/issues/449)
- Updated dependencies, including `quinn-proto` 0.11.16 to resolve GHSA-4w2j-m93h-cj5j.

## [v1.109.0]
- Added Buildkite agent-registration and cluster-token detection, and LarkSuite / Feishu App ID and App Secret detection with validation. [#434](https://github.com/mongodb/kingfisher/issues/434)
- Added AWS session-token validation using the associated access key ID and secret access key.
- Fixed Windows release ZIP archives to use portable entry paths, avoiding `unzip` warnings and non-zero extraction exits. [#436](https://github.com/mongodb/kingfisher/issues/436)
- Fixed Voyage AI validation with a reliable embeddings API check.
- Standardized case-insensitive detection-rule capture classes and refreshed built-in coverage documentation.

## [v1.108.0]
- Fixed Disqus API key and secret detection and validation by using the documented `pages/list` endpoint and requiring a successful response envelope.
- Fixed Sentry token detection and validation false negatives by supporting documented user and organization token formats and treating authenticated `403` responses without `org:read` as active.
- Refreshed built-in rule documentation to reflect the current rule and provider counts.
- Improvements and refinements to detection rules and validation across several providers.

## [v1.107.0]
- Fixed Windows self-updates for Deflate-compressed ZIP releases.
- Security: fixed validation redaction bypasses, redacted webhook report metadata, and bounded TAR extraction.
- Added detection and validation rules for 25+ new provider families: Anthropic, Airtable, Browserbase, Cartesia, Cielo, Civo, Exoscale, Greptile, Infomaniak, Kimi (Moonshot AI), LightOn, Mailgun, MessageBird, Nango, New Relic, Novu, OVHcloud, PlanetScale, Polymarket, Silicon Flow, Twitter/X, Turso, Upstage, Yandex — plus expanded Slack, Volcengine, JWT, Linear, and Pinecone coverage. Built-in coverage is now 1,006 rules (876 standalone detectors + 130 dependent rules), with 511 standalone detectors supporting live validation.
- Migrated the TLS and JWT-signing crypto backend from `ring` to `aws-lc-rs` across all validators (GCP, Postgres, raw), the main binary's default provider installation, the MongoDB driver, and gcloud-storage, consolidating on a single FIPS-eligible crypto provider.
- Removed `include_dir` and `color-backtrace`; trimmed `clap` to `default-features = false` and `tokio` from `"full"` to specific features; added per-package `opt-level = "z"` for cold crates in the release profile. Viewer assets and builtin rules are now gzip-compressed at build time via `build.rs` and lazily decompressed at runtime, replacing `include_dir` directory embedding.
- Improved Docker builds in the Makefile: added `SKIP_TESTS=1` to skip tests, a separate `CARGO_TARGET_DIR=target-docker` to avoid clobbering host build artifacts, and `bash` to the Alpine package list.
- Reworked `blast-radius` provider parsing from clap `ValueEnum` to a custom `FromStr` parser with flexible aliases (`mongo`, `hf`, `wandb`, `msteams`, `brevo`, `do`, `ibm`, `tfc`, etc.) and clearer error messages.

## [v1.106.0]
- Added 3 detection rules derived from Titus: `kingfisher.ansible.1` (Ansible Vault encrypted secret blobs), `kingfisher.html.1` (credentials pre-populated in HTML `<input type="password">` value attributes), and `kingfisher.jamf.3` (JAMF Pro API client credentials with OAuth2 client-credentials validation via the Jamf Pro `/api/v1/oauth/token` endpoint). Also added `kingfisher.jamf.1` and `kingfisher.jamf.2` as invisible helper rules capturing the Jamf Pro server URL and API client ID. Built-in coverage is now 1,005 rules (875 standalone detectors + 130 dependent rules), with 511 standalone detectors supporting live validation.
- Added `$ANSIBLE_VAULT` and `<input` to the self-identifying pattern markers in `rules_database.rs` so these structurally-anchored rules bypass the HTML/CSS parser context gate.
- Added content-based ZIP detection so Terraform plan files (e.g. `tfplan`, `*.plan` — real ZIPs with no archive extension) are extracted and scanned instead of treated as opaque compressed bytes; a file whose bytes begin with a ZIP signature is now extracted regardless of name, reusing the existing `looks_like_zip()` magic-byte helper. Non-ZIP files are untouched, so plain-text `*.plan` files are not mis-extracted. Content-detected ZIPs go through the same bounded in-memory extractor with unchanged zip-slip protection and zip-bomb caps, respect `--no-extract-archives` and `--no-binary`, and empty or unreadable ZIPs fall back to raw-byte scanning. The only added cost is a single 4-byte header read per file whose extension is not already a recognized archive. Verified against a real Terraform plan: 0 → 9 findings (AWS keys, Vault token, JWT, bcrypt hashes). @beer4code
- Merged the open dependabot "bump" PRs from `main`: CI/action bumps for `dtolnay/rust-toolchain`, `actions/setup-python` (6.2.0 → 6.3.0), and `google/clusterfuzzlite` build/run fuzzers actions (82652fb → 884713a) across the `cflite_batch` and `cflite_pr` workflows.
- Bumped `gix` from 0.84 to 0.85 in `kingfisher-core`, and applied cargo minor/patch updates: `aws-sdk-ec2` 1.232.1 → 1.233.0, `aws-sdk-lambda` 1.128.0 → 1.129.0, plus the cargo-patch group (8 crate updates) and a `rand` 0.10.0 → 0.10.1 bump in the `fuzz` crate.
- Reconciled the workspace and `fuzz` lockfiles after stacking the dependabot updates, and removed a duplicate `base32` package block that PR #330 introduced into `fuzz/Cargo.lock`.

## [v1.105.0]
- Fixed the Dynatrace token rule with a corrected regex and tenant-scoped validation.
  Thanks @beer4code. [#413](https://github.com/mongodb/kingfisher/pull/413)
- Added GitHub public-event scanning via `--public-events`, with repeated `--user` or `--user-file` inputs and push/branch/create event expansion into commit, branch, or repository scans.
- Expanded access-map coverage for Azure, AWS, Hugging Face, and Salesforce, including Azure credential aliases, AWS IAM policy evaluation, Hugging Face bucket metadata, and Salesforce API-version discovery plus read-only object and permission enumeration.
- Added Hugging Face bucket scanning support, including `owner/bucket` and `hf://buckets/...` targets plus recursive bucket-tree enumeration.
- Added Slack file scanning alongside message search, including downloading accessible files for scanning; private file downloads require `files:read`.
- Added rule selection exclusions for scans via repeated `--exclude-rule` flags and `rules.disabled` in `kingfisher.yaml`, alongside the existing include selectors.
- Improved the access-map docs and HTML viewer for the new Azure, AWS, Hugging Face, and Salesforce resource mappings.
- Added SARIF import support to the report viewer, including `.sarif` uploads and Kingfisher SARIF metadata recovery alongside existing JSON/JSONL support.


## [v1.104.0]
- Compiled Vectorscan rule caching is now enabled by default, with `--no-rule-cache` available for opt-out and `--rule-cache-dir` / `KF_RULE_CACHE_DIR` for custom or Docker-mounted cache locations.
- Cache entries are keyed so built-in and external `--rules-path` rule changes refresh automatically; stale, corrupt, unreadable, or unwritable cache entries fall back to normal compilation without failing the scan.
- Added INFO logging for the cache location in use, plus `kingfisher rules compile-cache` for prebuilding the cache explicitly.
- Added opt-in rule cache pruning via `--prune-rule-cache` and `kingfisher rules prune-cache`, with entry-count and age thresholds.

## [v1.103.0]
- Git clone and remote-update operations now enforce wall-clock timeouts (20 min and 10 min defaults respectively) so a single unresponsive remote cannot park a clone worker indefinitely. Configurable via `KF_GIT_CLONE_TIMEOUT_SECS` and `KF_GIT_UPDATE_TIMEOUT_SECS`.
- Deadline enforcement is now propagated through repository object indexing, commit-graph traversal, tree traversal, and blob metadata assembly, replacing the previous 100 ms polling loop with cooperative cancellation at each phase boundary.
- Bounded concurrent in-flight repo scans with a permit pool sized at `2× repo_concurrency`. Without this cap, a large multi-repo scan could queue thousands of closures into rayon's unbounded work queue and exhaust memory before any scan completed. Pass `-v` to enable a saturation-tracker thread that logs queue depth, active scan count, and permit availability every ~15 s.
- Resilient tar archive extraction: truncated or malformed archives now yield whatever entries completed successfully instead of failing the whole archive. If no entry completed, the archive falls back to a raw-bytes scan rather than being silently skipped.
- Archive decompression failures (broken zip, asar, etc.) now fall back to scanning the file's raw bytes instead of skipping the file entirely.
- Raised the single-stream decompression cap from 512 MB to 4 GB.
- Demoted expected truncation and path-filter log events from `warn` to `debug` across tar, zip, and asar extractors to reduce noise in normal operation.
- Context verifier now stitches split assignments — where the variable name appears on one line and the value on the next — into a single candidate, so secrets assigned across two lines are no longer missed.
- Expanded string literal coverage in the context verifier: Rust raw strings (`r#"..."#`, `br#"..."#`), Python/Ruby triple-quoted strings (`"""..."""`, `'''...'''`), C# interpolated-verbatim strings (`$@"..."`, `@$"..."`), and language-prefix variants (`b"..."`, `f"..."`, `rb"..."`, etc.) are all now recognized and correctly stripped.
- Go backtick strings are now parsed as verbatim string literals in the context verifier.
- Hex and underscore-separated numeric literals (`0xFF`, `1_000_000`) are now matched in assignment patterns.

## [v1.102.0]
- Security: hardened ASAR and in-memory archive extraction to skip traversal or absolute entry paths before writing to the temp extraction directory.
- Security: git clone provider tokens (`KF_GITHUB_TOKEN`, `KF_GITLAB_TOKEN`, `KF_GITEA_TOKEN`, `KF_AZURE_TOKEN`, `KF_HUGGINGFACE_TOKEN`) are now installed as host-scoped, HTTPS-only credential helpers (`credential.https://<host>.helper`) instead of unscoped global ones, so a malicious clone target can no longer capture them via an auth challenge. Trusted hosts derive from each provider's SaaS default plus any configured `--<provider>-api-url`/`--azure-base-url`/`--endpoint`, preserving GitHub Enterprise and other self-hosted flows.
- Security: `--output` report files are opened with `O_NOFOLLOW` (with a symlink pre-check on non-Unix) so a symlink planted at the report path inside a scanned repository can no longer redirect the write to truncate or overwrite an arbitrary file.
- Security: single-stream gzip/bzip2/xz/zlib decompression is now bounded by a 512 MB decompressed-byte cap, preventing a small compression bomb from exhausting disk during a scan.
- Added 3 detection and validation rules for Cognition Devin API credentials: `kingfisher.devin.1` (legacy personal keys, `apk_user_` prefix), `kingfisher.devin.2` (legacy service keys, `apk_` prefix), and `kingfisher.devin.3` (v3 service-user tokens, `cog_` prefix / RFC 4648 base32). Live validation uses `GET /v1/sessions` for `apk_*` keys and `GET /v3/self` for `cog_` tokens.
- Added `kingfisher scan docker --archive <image.tar>` for scanning saved Docker/OCI image archives directly, including OCI-layout `docker save` output and compressed tar archives.

## [v1.101.0]
- Fixed asymmetric JWT validation panics by using a single `jsonwebtoken` crypto backend and adding RS256 regression coverage. Thanks @AgentEnder. [#386](https://github.com/mongodb/kingfisher/pull/386)
- Validator panics now fail that validation result instead of crashing the scan, with panic payloads kept out of cached and user-visible validation responses. Thanks @AgentEnder. [#387](https://github.com/mongodb/kingfisher/pull/387)
- Reduced `failed to spawn thread` errors in validation-heavy scans by capping Tokio blocking pools for the main and artifact-fetcher runtimes and raising the Unix soft `RLIMIT_NPROC` before worker startup.

## [v1.100.0]
- Archive scanning now reaches inside Android/iOS app packages: added `apk`, `aab`, and `ipa` to the recognized ZIP-based archive formats so secrets embedded in APK/AAB/IPA contents (e.g. `classes*.dex`, `res/values/strings.xml`) are extracted and matched.
- Git repository scans now extract archive blobs encountered in the object database, not just on the filesystem. Previously a `.zip`/`.jar`/`.apk`/`.tar.gz` committed to a repo was scanned as raw compressed bytes, so secrets inside it were invisible. The git enumerator fans each archive entry out as a synthetic `<archive>!<entry>` blob with the original commit metadata. Honors `--no-extract-archives` for opt-out.
- Fixed tar-wrapped archive extraction for `.tgz` and `.tar.*` files, and made dependent credential validation deduplication preserve per-occurrence context so repeated secrets validate with the correct nearby companion value.
- Performance: ZIP-based git blobs ≤ 64 MB extract entirely in memory (no temp-file round trip), beating the v1.99.0 baseline by ~15% on a 80 GiB monorepo despite scanning ~300K additional archive-content blobs. Larger archives auto-fall-back to a disk-streaming extractor.
- Memory safety: hard caps on archive extraction — 64 MB compressed pre-flight, 256 MB aggregate decompressed per archive (in-memory and disk paths), 512 MB per entry, plus a `PK\x03\x04` magic-byte gate. Worst-case footprint is bounded at ~`num_jobs * 320 MB`.
- Switched `jsonwebtoken` to its `rust_crypto` backend (eliminates our scanner's pull on `aws-lc-rs`), bumped workspace `hmac` 0.12→0.13, `sha1` 0.10→0.11, `sha2` 0.10→0.11 to deduplicate our internal crypto code with the AWS sigv4 side, and migrated affected call sites in `kingfisher-core`, `kingfisher-rules`, and `kingfisher-scanner` to the digest-0.11 API (`hex::encode` for hex digests, explicit `KeyInit` import for HMAC).

## [v1.99.0]
- Fixed [#371](https://github.com/mongodb/kingfisher/issues/371): `pip install kingfisher-bin` on glibc Linux distros (Ubuntu, Debian, RHEL, Fedora, …) installed a macOS Mach-O binary and failed with `OSError: [Errno 8] Exec format error`. Linux wheels are now tagged `manylinux_2_17_<arch>.musllinux_1_2_<arch>` (instead of `musllinux_1_2_<arch>` only), so pip accepts them on both glibc-2.17+ and musl distros. The `pypi/hatch_build.py` hook now hard-fails when `KINGFISHER_PYPI_WHEEL_TAG` is unset, and the publish workflow refuses to upload any `py3-none-any.whl`, so the v1.92.0-era pure-Python wheel cannot recur.
- `--self-update` (alias `--update`) on a scan or other command now **re-execs into the freshly installed binary** so the current invocation completes with the new code and the latest detection rules. Previously the on-disk binary was replaced but the running process kept using the old in-memory version, requiring a second invocation to pick up the changes. On Unix this is a true `exec()` (same PID); on Windows the new binary is spawned and the parent exits with its status code. The explicit `kingfisher self-update` subcommand still updates and exits without re-execing. Self-update now also covers Windows arm64 (the asset was already published; the runtime cfg map gained the missing arm). See `docs/ADVANCED.md` → *Update Checks*.
- `--include-contributors` now respects `--github-repo-type` when enumerating contributor-owned repositories: by default contributor forks are excluded (matching the existing `Source` default), previously they were always included regardless of the flag. Added a new `--github-repo-type all` option to opt into the prior behavior of scanning both source and fork repos for contributors, organizations, and users.
- **Access Map:** Pinecone API keys (validated `kingfisher.pinecone.1`): caller resources via `GET /indexes` (with serverless cloud/region or pod environment metadata, deletion-protection state) and `GET /collections`; standalone `kingfisher access-map pinecone` (alias `pinecone.io`).
- Added `--blast-radius` as an alias for `--access-map` on `kingfisher scan`, and `kingfisher blast-radius <provider>` as an alias for the `kingfisher access-map <provider>` subcommand, so the user-facing "blast radius" concept matches the CLI invocation.
- **Webhook alerting — Discord, Mattermost, and Google Chat targets:** `--alert-format` now accepts `discord` (color-coded embeds), `mattermost` (Slack-compatible attachments), and `googlechat` (`cardsV2` cards). Discord and Google Chat URLs are auto-inferred from the webhook host; Mattermost requires `--alert-format mattermost` since it is always self-hosted. All five chat targets (Slack, Teams, Discord, Mattermost, Google Chat) plus the Generic JSON sink can be combined in a single run via repeated `--alert-webhook` flags or `alerts.webhooks` entries in `kingfisher.yaml`.
- **Webhook alerting — `--alert-detail` mode:** new `--alert-detail auto|summary|detail` flag controls per-finding verbosity. `auto` (default) renders inline findings for ≤ 25 filtered results and drops to a summary card for larger scans so high-volume runs do not flood the channel. `summary` always suppresses per-finding blocks; `detail` always renders them. Per-webhook overrides are available via `detail:` in `kingfisher.yaml`.
- **Webhook alerting — `--alert-report-url` pivot link:** pass a CI run URL (or set `KINGFISHER_ALERT_REPORT_URL`) to embed a one-click "Full report →" link in every chat payload. In GitHub Actions, pair with `github.server_url/${{ github.repository }}/actions/runs/${{ github.run_id }}` to land the responder directly in the SARIF view for that run.
- **Webhook alerting — fingerprints in chat payloads:** every finding rendered in detail mode now includes its stable `fingerprint` ID (e.g. `fp:1635470773610661884`), matching the value emitted in JSON/JSONL/SARIF/baseline outputs. SOAR playbooks and SIEM rules can use these IDs to dedupe across runs without a separate correlation step.
- **Webhook alerting — scan target in all alert modes:** the "Target" line in chat payloads now correctly reflects the actual scan target for all input modes (GitHub org/user, GitLab group, Bitbucket workspace, S3/GCS bucket, Docker image, Jira/Confluence, Slack, Teams, Postman, etc.), not just local path scans.
- **`kingfisher.yaml` reaches near-CLI parity:** scalar overrides for `--confidence`, `--redact`, `--format`, `--baseline-file`, `--tls-mode`, validation tuning (timeout / retries / rps / per-rule rps), filters (`--max-file-size`, `--no-binary`, `--extraction-depth`, `--skip-aws-account*`), output (`--output`), git options (`--git-clone-dir`, `--keep-clones`, `--repo-clone-limit`, `--include-contributors`), `alerts.defaults.*`, and global flags (`--allow-internal-ips`, `--no-update-check`, `--user-agent-suffix`, `--endpoint`). Precedence is `CLI > env > config > built-in default` (clap `ValueSource` decides per-flag); list-typed values stay additive. Scan-target inputs (paths, `--git-url`, provider user/org/bucket flags) remain CLI-only by design. The config is loaded **only** when `--config FILE` is passed explicitly — there is no auto-discovery, so scan results never depend on which directory the binary was launched from. See `docs/CONFIG.md`.
- **`kingfisher config init` subcommand:** convert an existing `kingfisher scan ...` invocation into a reusable `kingfisher.yaml` by replacing `scan` with `config init` (e.g. `kingfisher config init --confidence high --redact --exclude vendor/ > kingfisher.yaml`). Only flags the user actually supplied appear in the output — clap defaults are stripped — and scan-target inputs are dropped. Writes to stdout by default, or to `--out FILE` (with `--force` to overwrite).
- **Access Map UI redesign** in the report viewer: identities are now grouped into collapsible per-provider sections (admin-bearing providers first); permissions are classified by severity (admin / privilege escalation / risky / read-only) with color-coded badges and rollup chips on each card header; the expanded card body renders permissions **once per group** with a "These permissions apply to all N resources above" banner instead of repeating the same 50+ badges per resource; duplicate-named identities (e.g., multiple MongoDB `admin` tokens) now display a discriminator subtitle (`identity_id · access_type`) so they're tellable apart; new "Critical only" toolbar toggle (persisted in `localStorage`) hides read-only permissions and zero-risk identities; the stats bar gained an admin-permission count. Imported TruffleHog/Gitleaks reports keep the previous flat rendering as a backwards-compatible fallback. Underlying JSON now includes `permissions_by_severity` and an `identity.context` discriminator on each `AccessMapEntry`.

## [v1.98.0]
- Bounded disk usage for large multi-repo scans (e.g. `--include-contributors --repo-artifacts` against orgs with thousands of repos): cloning, artifact fetching, and scanning now run concurrently through bounded channels, and each cloned repo is removed from the temp directory as soon as its scan completes. On-disk footprint stays roughly `O(num_jobs)` regardless of total repo count instead of growing without bound. `--keep-clones` and `--git-clone-dir` opt out of the per-repo cleanup as before.
- Parallelized `--repo-artifacts` fetching with `buffer_unordered(num_jobs)` so issue/PR/wiki API calls run concurrently and stream into the scan loop, replacing the previous per-repo serial loop that delayed the start of scanning by hours on large fan-outs.
- Streamed `--format json` output as compact one-envelope-per-line so concatenated per-repo emits from the parallel scan path produce valid JSONL that `kingfisher view` can load. Pipe through `jq .` for pretty-printed output.
- Fixed a panic in the lexer when a string literal ends in a trailing backslash (`'... \`); the escape handling now clamps past-EOF so `extract_literal_values` returns instead of slicing out of bounds.
- Added first-class **Postman** scanning target: new `kingfisher scan postman` subcommand (and equivalent `--postman-*` flags) fetches workspaces, collections, and environments via the Postman API and scans them for hard-coded credentials in request `auth` blocks, pre-request/test scripts, saved example responses, and — notably — `secret`-typed environment variables, which the API returns in plaintext despite the UI mask. Selectors: `--workspace`, `--collection`, `--environment`, `--all`, with optional `--include-mocks-monitors` and `--api-url` for self-hosted endpoints. Authenticates via `KF_POSTMAN_TOKEN` (or `POSTMAN_API_KEY`) sent as `X-Api-Key`; honors `X-RateLimit-RetryAfter` on 429s. Findings link back to `https://go.postman.co/...` URLs in reports.
- Fixed [#359](https://github.com/mongodb/kingfisher/issues/359): added `kingfisher.github.9` to detect the new ~520-character stateless GitHub App installation token format (`ghs_<APP_ID>_<JWT>`). The legacy 36-character `ghs_` rule (`kingfisher.github.5`) is retained for older / GHES-issued tokens that are still in circulation. 
- Added provider endpoint overrides for validation and revocation via global `--endpoint PROVIDER=URL` and `--endpoint-config FILE`, with built-in support for self-hosted GitHub, GitLab, Gitea, Jira, Confluence, and Artifactory instances.

## [v1.97.0]
- **Report viewer cross-tool triage:** when a Kingfisher report is loaded alongside a Gitleaks or TruffleHog report, matching imported findings are enriched with Kingfisher's validation verdict, validation response, validate command, and revoke command. Matching is keyed on `commit + file + line` with a `file + line` fallback, and enriched rows show an "Enriched by Kingfisher" callout in the detail panel plus an "Enriched" chip in the findings table. Added a **Source** column to the findings table; a new **Duplicates Removed by Tool** dashboard panel showing per-tool cards for Kingfisher / TruffleHog / Gitleaks; and an upload-time **Deduplicate findings** toggle (on by default) so users can inspect the raw rows before fingerprint dedup when needed.
- Fixed the HTML report viewer dark mode so charts redraw correctly on theme changes and follow the system color scheme until manually overridden.
- Fixed [#344](https://github.com/mongodb/kingfisher/issues/344): baseline fingerprints no longer have to be hexadecimal. The fingerprint value emitted by scan output (JSON, JSONL, pretty, SARIF) can now be copied directly into a baseline file and will match on the next scan. `--manage-baseline` now writes fingerprints in decimal to match scan output, and legacy 16-char hex (and `0x`-prefixed hex) entries continue to be accepted, so existing baseline files keep working unchanged.
- Expanded the bundled ruleset to **942 rules** (820 standalone detectors + 122 dependent rules), with **484 standalone detectors** now including live HTTP / service-specific validation.
- Documentation: expanded coverage of the **Report Viewer & Triager** across `README.md`, `docs/USAGE.md`, and the docs site (`docs-site/docs/features/report-viewer.md`, `docs-site/docs/usage/basic-scanning.md`). The same viewer is available locally via `kingfisher view <report.json>` and as a hosted static upload-based page at [https://mongodb.github.io/kingfisher/viewer/](https://mongodb.github.io/kingfisher/viewer/). Both forms import Kingfisher, Gitleaks, and TruffleHog JSON/JSONL for cross-tool triage with fingerprint-based deduplication and blast-radius rendering.

## [v1.96.0]
- Added archive extraction for three Korean formats: HWPX (Hancom OWPML ZIP container), HWP (Hancom 5.x OLE2/CFBF binary — streams decoded via raw DEFLATE / zlib fallbacks), and EGG (ALZip; registered for enumeration and scanned as raw bytes since no open-source extractor exists).
- Added live HTTP validation for 18 rules across 15 providers: Val Town, Polar, hCaptcha, Thunderstore, Elastic Cloud (2 rules), LlamaCloud, Gemfury (2 rules), Vonage, ThingsBoard, Zapier, Facebook Access Token, GitLab Session Cookie, PostHog Feature Flags, Unkey API Key, and Hop.io (2 rules).
- Added revocation support for 7 rules across 6 providers: Discord webhooks (single-step DELETE), DigitalOcean PATs (self-revoke via OAuth), and multi-step HttpMultiStep revocation for LaunchDarkly, Resend, Linode, and Netlify (2 rules). Built-in revocation coverage is now 34 provider families with 53 revocation-enabled rules.
- Expanded Alibaba Cloud coverage with STS temporary credential detection for STS access key IDs, STS security tokens, and STS access key secrets. Built-in rule coverage is now 923 rules total.
- **Access Map:** Alibaba Cloud long-lived and STS access key pairs (validated `kingfisher.alibabacloud.2` and `kingfisher.alibabacloud.5`): caller identity via STS GetCallerIdentity; standalone `kingfisher blast-radius alibaba` (alias `aliyun`).
- **Access Map:** monday.com API tokens (validated `kingfisher.monday.1`) and Asana personal access / OAuth tokens (validated `kingfisher.asana.3`, `kingfisher.asana.4`, `kingfisher.asana.5`). Monday maps the caller via the `me { account, teams }` GraphQL query and enumerates accessible workspaces and boards; Asana resolves the caller via `/users/me` and enumerates accessible workspaces, organizations, projects, and team memberships. Standalone `kingfisher blast-radius monday` and `kingfisher blast-radius asana`.
- **Report viewer:** Import Gitleaks and TruffleHog JSON into the bundled local viewer with deduplication for repeated imported findings, and publish a static upload-based viewer on the docs site for GitHub Pages hosting. See `docs/USAGE.md`.
- Fixed parser-based context gating so assignment-style contextual secrets still scan in raw text when parser verification is unavailable, instead of being dropped.
- Fixed dependent-variable pairing for HTTP validation so rules use the nearest helper match in-file, and updated Pinata detection/validation to reliably catch API key IDs, API secrets, and JWTs, including key+secret validation.
- Corrected several newly added SaaS rules and validators, including LiveKit (with dependent API secret validation), Tinybird, Inngest, Tolgee, Unkey, Composio, Hex.pm, Trigger.dev, Voiceflow, WorkOS, and Infisical.
- Added 61 new detection rules across 46 providers: Axiom (API token + PAT), Trigger.dev (secret key + PAT), Dub.co, Svix webhook signing secret, Liveblocks, Inngest (signing key + event key), Seam, Courier, Cal.com, Arcjet, WarpStream, Mem0, Mintlify, Pirsch, Tinybird, Tolgee (project key + PAT), Ory (API key + session + OAuth2 tokens), Xendit, Xata, Crossmint (server + client keys), DeepL (Free + Pro), Flagsmith, E2B, Infisical, WooCommerce (consumer key + secret), Nightfall AI, Ramp (client ID + secret), Hex.pm (personal + workspace tokens), Convex deploy key, MiniMax, Mappedin (key + secret), Pollinations (secret + publishable), Fal.ai, Aikido, Hack Club, GuardSquare, Browser Use, Composio, Gamma, Hex.tech, Mastra, redirect.pizza, Upstash, and WorkOS. Also added new prefixed-token rules for Netlify (`nfp_`), Cloudflare (`cfut_`), and Supabase (`sb_publishable_`). Added live HTTP validation for 30 of these rules.
- Added 32 new detection rules across 25 providers: Ghost CMS (admin + content keys), UpCloud (`ucat_`), Voiceflow (`VF.DM.`/`VF.WS.`), Robinhood Crypto (`rh-api-`), ClickUp (`pk_`), Unleash (client/admin + personal tokens), ConfigCat (standard + extended SDK keys), SaladCloud (`salad_cloud_`), Tigris (`tid_`/`tsec_`), Portainer (`ptr_`), Permit.io (`permit_key_`), Builder.io (`bpk-`), LiveKit (API key + secret), Close CRM (`api_`), Hetzner Cloud, Censys (API ID + secret), Wistia, PandaDoc, Pinata (key + secret), ZeroTier, Detectify, ChartMogul, Moralis, ButterCMS, and Loops. Includes HTTP validation for 19 of these rules.
- Removed 17 direct dependencies from the root crate by dropping unused deps (`p256`, `ed25519-dalek`, `jsonwebtoken`, `gitlab`, `lazy_static`, `base32`, `pem`, `byteorder`, `reqwest-middleware`, `sha1`, `time`, `ring`, `num_cpus`, `strum_macros`), replacing `once_cell` with `std::sync::{LazyLock, OnceLock}`, and using `std::thread::available_parallelism()` in place of `num_cpus`. Salt generation now uses `rand` instead of `ring`, and all `strum_macros::Display` imports are consolidated under `strum::Display`.
- Migrated the workspace to Rust Edition 2024 (MSRV 1.94) and refactored nested `if let` chains in core/scanner hot paths (content-type detection, origin parsing, GCP/Harness/Azure DevOps access maps, GitHub/GitLab repo parsing, dependent-variable pairing) to use stable let-chains for flatter control flow.
- Tightened lint hygiene by converting stable `#[allow(...)]` attributes to `#[expect(...)]` across the workspace (e.g. `dead_code`, `clippy::too_many_arguments`, `clippy::large_enum_variant`) so the compiler surfaces stale suppressions as warnings.

## [v1.95.0]
- Fixed scan performance regression: the rule profiler was unconditionally active even without `--rule-stats`, causing RwLock contention across scan threads. Scans are now ~15% faster than v1.94.0.
- Added 80+ built-in rules, bringing the bundled ruleset to 825 total. New coverage includes Amazon OAuth, Asaas, multiple Azure credential families, Bitrise, Canva, CockroachDB, eBay, Elastic, hCaptcha, Highnote, Lichess, MailerSend, Onfido, Paddle, Pangea, Persona, Pinterest, Proof, Rootly, Runpod, Telnyx, Thunderstore, Valtown, Volcengine, and more.
- Replaced tree-sitter with a parser-based context verifier built from handwritten lexers plus `tl`/`cssparser`, preserving context-dependent matching.
- Added a `validation: type: Raw` exception path for provider-specific checks, with new raw validators for Azure Batch, FTP, Kraken, LDAP, RabbitMQ, and Redis. Also added stable request-scoped template values plus new Liquid filters for HMAC-SHA384 hex output and timestamp generation.
- Expanded live validation coverage for several built-in rules, including Agora, Bitfinex, DocuSign, Dwolla, GitLab, KuCoin, RingCentral, Snowflake, Tableau, Trello, and Webex. Also tightened newly added helper regex to avoid high-match scan regressions, and made preflight-blocked raw validations report as skipped/not attempted instead of failed.

## [v1.94.0]
- Updated vendored `vectorscan-rs` from v0.0.5 (Vectorscan 5.4.11) to v0.0.6 (Vectorscan 5.4.12). The upstream crate now ships pre-extracted sources instead of a tarball+patch, and fixes the `cpu_native` feature flag. Local Windows and musl build patches have been re-applied.
- Added more built-in rules

## [v1.93.0]
- **Access Map: added 21 new blast radius providers**, bringing the total to 39. New providers: Airtable, Algolia, Artifactory, Auth0, CircleCI, DigitalOcean, Fastly, HubSpot, IBM Cloud, Jira, MySQL, PayPal, Plaid, SendGrid, Sendinblue/Brevo, Shopify, Square, Stripe, Terraform Cloud, JFrog Xray, and Zendesk. Each provider maps leaked credentials to their effective identity, permissions, and exposed resources.
- **Access Map: expanded provider depth** for existing integrations. AWS now enumerates SQS, SNS, RDS, ECR, and SSM Parameter Store in addition to the earlier core services; Azure Storage now maps Blob containers, File shares, and Queues from account keys; OpenAI now enumerates visible models, files, assistants, and fine-tuning jobs; Hugging Face now includes datasets and Spaces alongside models; Anthropic now surfaces visible organization API keys.
- Folded in a set of safe dependency bumps from open maintenance PRs, including `strum`, `sysinfo`, `hmac`, `sha1`, `sha2`, `gitlab`, and `oci-client`, with small compatibility fixes in runtime hashing, system memory detection, and Azure signing code.
- Added Mermaid architecture documentation in `docs/ARCHITECTURE.md`, covering the main Kingfisher components, command paths, and scan flow at a high level.
- Expanded `docs/LIBRARY.md` with Mermaid diagrams showing the relationships and internal structure of `kingfisher-core`, `kingfisher-rules`, and `kingfisher-scanner`.

## [v1.92.0]
- Added new built-in rules for Etsy, Flutterwave, Freemius, JFrog, Kraken, KuCoin, Trello, Octopus Deploy, OpenShift, Private AI, SettleMint, Sidekiq, and Polymarket.
- Added live HTTP validation for Etsy, JFrog, Octopus Deploy, OpenShift, and Private AI where provider documentation supported reliable token-only checks.
- Added detection + validation rules for Anthropic Admin, Azure Speech, Azure Translator, Databento, DataStax Astra, DevCycle, Fullstory, GC Notify, and Stytch; built-in runtime rule count is now 601 with `--confidence=low`.
- Added Heroku token revocation support for both legacy UUID-format tokens and `HRKU-` platform tokens via the OAuth authorizations API.
- Added `hmac_sha256_b64key` Liquid filter for HMAC-SHA256 signing with base64-encoded keys (decodes key to raw bytes before signing), enabling correct Azure Notification Hub SAS validation.
- Integrated SLSA v3 provenance generation into the release workflow; hash computation now scopes to build artifacts only for idempotent re-runs.
- Removed Zapier webhook live validation (GET to a catch hook triggers the Zap).
- Hardened Heroku revocation regex to prevent crossing JSON object boundaries when extracting authorization IDs.
- Fixed Zendesk subdomain regex to reject trailing hyphens; renamed `ZENDESK_SUBDOMAIN` to `ZENDESK_HOST` for clarity.
- Fixed Stytch and Polymarket trailing `\b` boundaries that prevented matching base64-padded secrets ending with `=`.
- Tightened Kubernetes API Server URL pattern to require kube-specific identifiers, preventing bootstrap tokens from binding to unrelated `server:` entries.

## [v1.91.0]
- Added SSRF protection for credential validation: outbound HTTP requests now block connections to loopback, private, link-local, and other non-public IP addresses. HTTP redirect targets are DNS-resolved and validated against the same SSRF rules. Use `--allow-internal-ips` to opt out when scanning internal infrastructure.
- Consolidated JWT SSRF checks to use the shared `is_ssrf_safe_ip` function, covering additional reserved ranges (CGNAT, documentation, benchmarking, IPv6 unique-local).
- Removed `ipnet` dependency from `kingfisher-scanner` (no longer needed).
- Remediated current RustSec vulnerability findings by upgrading core dependencies including `gix`, `mysql_async`, `axum`, `indicatif`, `quick-xml`, and `console`.
- Added `make audit-deps` to run `cargo audit` locally and report vulnerable dependencies.
- Refreshed pinned GitHub Actions for `swatinem/rust-cache`, `msys2/setup-msys2`, and `ncipollo/release-action`, and configured Dependabot to ignore selected GitHub Action major-version bumps.
- OpenSSF Scorecard hardening: added `SECURITY.md`, `.github/dependabot.yml`, pinned all GitHub Actions by SHA, fixed dangerous workflow expression injection patterns, added top-level `permissions: {}` to `pypi.yml`, and added SLSA provenance generation for releases.
- Added ClusterFuzzLite integration with four fuzz targets (entropy, location mapping, base64 decoding, span deduplication) and a `make fuzz` target for local fuzzing.

## [v1.90.0]
- Added `--max-validation-response-length <BYTES>` for `scan` to control validation response storage truncation (default: `2048`, `0` disables truncation).
- Updated `--full-validation-response` to bypass both validation storage truncation and reporter truncation, preserving complete response bodies end-to-end for parsing/reporting workflows.
- Added Testkube detection/validation coverage with `kingfisher.testkube.*` rules for API keys plus dependent organization/environment IDs used for live API validation.
- Improved TrueNAS rule

## [v1.89.0]
- Added TOON output for `scan`, `validate`, and `revoke`, optimized for LLM/agent workflows; prefer `--format toon` when calling Kingfisher from an LLM.
- Expanded built-in revocation support with new YAML revocation flows for Cloudflare, Confluent, Doppler, Mapbox, Particle.io, Twitch, and additional Vercel token formats.
- Added revocation coverage documentation: new `docs/REVOCATION_PROVIDERS.md` matrix and README links highlighting supported revocation providers/rule IDs.
- Access Map: added Microsoft Teams provider. Parses Incoming Webhook URLs (legacy and workflow-based) to extract tenant and webhook identity, probes for active status, and reports channel-level blast radius. Supports standalone `blast-radius microsoftteams` (alias `msteams`) and automatic mapping for validated `kingfisher.msteams.*` and `kingfisher.microsoftteamswebhook.*` findings.
- Added Microsoft Teams scan target: `kingfisher scan teams "QUERY"` searches Teams messages via Microsoft Graph Search API and scans them for secrets, mirroring the Slack integration.
- Requires `KF_TEAMS_TOKEN` environment variable (Microsoft Graph access token with `ChannelMessage.Read.All` or `Chat.Read` permissions).
- Findings reference Teams message URLs in reports; see `docs/USAGE.md` and `docs/INTEGRATIONS.md` for authentication setup.

## [v1.88.0]
- Tree-sitter fallback behavior changed to be strictly additive: when parser context is unavailable, findings now fall back to Hyperscan/Vectorscan matches instead of being suppressed.
- Fixed dependent-rule reporting gaps (for example Algolia API keys) by preserving regex findings when tree-sitter is unavailable, while still marking validation as skipped when dependency inputs are missing.
- Expanded parser queries for C, Go, Java, JavaScript, and TypeScript to improve assignment/literal capture coverage (including template/raw string handling in JS/TS/Go).
- Added parser query quality gates: compile-time query validation tests plus fixture-based capture-count regression tests backed by `testdata/parsers/tree_sitter_capture_baseline.json`.
- Added inline-ignore coverage for directives placed on the line immediately before a single-line secret match.
- Updated tree-sitter documentation wording to align with `--turbo` terminology.

## [v1.87.0]
- Tree-sitter verification now runs for blobs from `0` bytes up to `128 KiB` (previously `1 KiB` to `64 KiB`), while remaining a post-regex verification step applied only to context-dependent candidate matches from Hyperscan/Vectorscan.
- False-positive reduction: Hyperscan/Vectorscan still scans everything first, then tree-sitter performs a second-pass verification only on auto-classified context-dependent findings; self-identifying/token-explicit findings stay regex-first.
- Hardened Perplexity API key validation to reject auth failures (`401`/`403`) and avoid false "Active Credential" results from error payloads.
- Fixed Yelp API key validation false positives by switching to an auth-enforcing endpoint (`/v3/businesses/search`) and adding explicit auth error guards.
- Added 37 new provider detection + HTTP validation rules: Ably, AbstractAPI, AbuseIPDB, AviationStack, Better Stack, Brevo, Clearout, Clerk, Cloudinary, Coinlayer, Contentstack, Currencylayer, Daily, Fixer, Geoapify, Hunter.io, Mux, NewsAPI, Numverify, OneSignal, Pinecone, Pingdom, Positionstack, Railway, Render, Rollbar, Salesloft, Sanity, StatusCake, Storyblok, UptimeRobot, urlscan.io, VirusTotal, WeatherAPI, Webflow, and ZeroBounce.
- Tightened regex specificity for newly added rules by replacing broad variable-length token captures with explicit fixed formats/lengths and aligned examples to pass `rules check`.

## [v1.86.0]
- GitLab scanning: honor OS-trusted internal CAs without requiring `SSL_CERT_FILE`, and preserve custom GitLab API ports in repository enumeration and artifact fetching.
- Added detection/validation rules for App Center, Branch.io, BrowserStack, Calendly, Cypress, Delighted, DeviantArt, Instagram, Iterable, Keen.io, Lokalise, Pendo, Razorpay, Spotify, WakaTime, WPEngine.
- Added revocation support for DeviantArt access tokens via the OAuth revoke endpoint and BrowserStack access keys via the key recycle endpoint.
- Windows builds: replaced `buildwin.bat` flow with Makefile-driven MinGW targets for `windows-x64` and `windows-arm64`, producing static `kingfisher.exe` artifacts packaged as `kingfisher-windows-*.zip` with checksums.
- GitHub Actions (`ci.yml`, `release.yml`): Windows jobs now build and test both x64 and arm64 via a matrix using `make windows-x64` / `make windows-arm64`.

## [v1.85.0]
- Report viewer: added `--view-report-port` and `--view-report-address` to `kingfisher scan --view-report`, and `--address` to `kingfisher view`, so the embedded report server can bind to `0.0.0.0` and be reached from the host when running in Docker. Use `--view-report-address 0.0.0.0` with `-p 7890:7890` (or `--view-report-port 7891` with `-p 7891:7891`) to view the HTML report at http://localhost:7890 from your host.
- Updated `kingfisher scan` to accept Git repository URLs as positional targets (for example `kingfisher scan github.com/org/repo` or `kingfisher scan https://gitlab.com/group/project.git`) without requiring `--git-url`.
- Deprecated `--git-url` while preserving backward compatibility; using the flag now emits a migration warning to prefer positional URL targets.
- Updated README/integration/usage/install/demo examples and CLI tests to use positional Git URL scanning syntax.
- Jira scanning: added `kingfisher scan jira --include-comments` and `--include-changelog` to scan per-issue comments and changelog entries, with paginated Jira comment fetching and ADF text normalization preserved for issue/comment content.
- Added `--turbo` mode: sets `--commit-metadata=false`, `--no-base64`, disables language detection, and disables tree-sitter parsing...for maximum scan speed. Findings will omit Git commit context (author, date, commit hash) and will not include Base64-decoded secrets.
- SQLite database scanning: kingfisher now detects and extracts SQLite files (`.db`, `.sqlite`, `.sqlite3`, etc.), dumping each table as SQL text with named columns so secrets stored in database rows are scannable. Extraction is enabled by default and can be disabled with `--no-extract-archives`.
- Python bytecode (.pyc) scanning: extracts string constants from compiled Python (`.pyc`, `.pyo`) files via marshal parsing so secrets embedded in bytecode are scannable. Extraction is enabled by default and can be disabled with `--no-extract-archives`.
- Performance: pipelined ODB enumeration — scanning now begins while blob OIDs are still being discovered, overlapping I/O with pattern matching.
- Performance: skip blobs smaller than 20 bytes during enumeration (too small to contain any secret).
- Performance: preserve pack-ascending blob order in the metadata path for better I/O locality when Rayon splits work.
- Performance: defer Git committer metadata materialization until commits actually introduce scannable blobs, reducing unnecessary string/time parsing work.
- Performance: push `--exclude` filtering into Git tree traversal so excluded paths/subtrees are pruned before blob-introduction bookkeeping.
- Performance: make Git repository object indexing single-pass (removed the extra ODB scan in `RepositoryIndex::new`).

## [v1.84.0]
- Added/updated `pipedrive` and `amplitude` rules
- Access Map: added Buildkite provider. Enumerates token scopes, user identity, organizations, and pipelines with severity classification based on scope risk.
- Access Map: added Harness provider. Uses `x-api-key` authentication to enumerate organizations/projects when permitted (best-effort).
- Access Map: added OpenAI provider. Supports standalone `blast-radius openai` and automatic mapping for validated `kingfisher.openai.*` findings. Enumerates organizations (from `/v1/me`), projects, and API key permission scopes by probing endpoints for restricted key detection.
- Access Map: added Anthropic provider. Supports standalone `blast-radius anthropic` and automatic mapping for validated `kingfisher.anthropic.*` findings.
- Access Map: added Salesforce provider. Supports standalone `blast-radius salesforce` (token + instance) and automatic mapping for validated `kingfisher.salesforce.*` findings.
- Added Weights & Biases support: new `kingfisher.wandb.2` rule for `wandb_v1_...` keys (legacy `kingfisher.wandb.1` retained), plus Access Map provider/CLI support (`weightsandbiases`, alias `wandb`).
- Reports: always emit `validate`/`revoke` command hints when supported by a rule (no suppression for missing template vars).
- Access Map GCP: added resource enumeration for Cloud KMS key rings, Cloud Functions, Firestore databases, Cloud Spanner instances, and project service accounts.
- Access Map GCP: populated `token_details` with service account metadata (display name, unique ID, disabled status).
- Access Map GCP: fixed BigQuery and Secret Manager risk assessment to detect write permissions and `secretmanager.versions.access`.
- Access Map GCP: added risk notes for KMS decrypt, Cloud Functions deploy, instance metadata injection, and secret value read access.
- Access Map GCP: expanded `testIamPermissions` fallback with 11 additional permission candidates.

## [v1.83.0]
- Kingfisher can now generate an auditor-friendly HTML report: `--format html --output kingfisher-audit.html`
- Architecture: split `matcher.rs` into a `src/matcher/` module directory with focused sub-modules (`base64_decode`, `captures`, `conversion`, `dedup`, `filter`, `fingerprint`). Decomposed `filter_match` into smaller validation helpers.
- Architecture: refactored `scanner/runner.rs` god function into phase-based helpers (`enumerate_all_repos`, `fetch_all_artifacts`, `run_sequential_scan`, `run_parallel_scan`, etc.) with a `ValidationDeps` type alias.
- Architecture: consolidated duplicated matching primitives (base64 detection, dedup, fingerprinting, secret capture selection) into `kingfisher-scanner::primitives` as the single source of truth; both the scanner crate and binary now share one implementation.
- Architecture: introduced `TokenAccessMapper` trait for access map providers, implemented for GitHub, GitLab, Slack, HuggingFace, Gitea, and Bitbucket.
- Architecture: moved `content_type` module to `kingfisher-core` crate where it logically belongs (zero binary-crate dependencies).
- Library crates: added an external-consumer integration test (`tests/library_crates_external_project.rs`) and fixed `kingfisher-scanner` manifest wiring by making `serde` a required dependency, ensuring `kingfisher-core`/`kingfisher-rules`/`kingfisher-scanner` compile and run from a non-kingfisher Rust project.
- Improved tree-sitter parsing + structured secret detection in source files. A Vectorscan pre-filter over the combined tree-sitter output avoids the O(results × rules) regex cost.
- Access Map: added Hugging Face, Gitea, Bitbucket, PostgreSQL, and MongoDB providers. All perform read-only enumeration with severity classification.
- Access Map: Hugging Face, Bitbucket, Postgres, and MongoDB credentials from scans are now auto-collected when using `--blast-radius`.
- Access Map CLI: added providers `huggingface`/`hf`, `gitea`, `bitbucket`, `postgres`, `mongodb`/`mongo`.
- Added `kingfisher.gitea.1` rule for Gitea access tokens with validation; self-revocation not supported (API requires Basic Auth).
- Added revocation for GitHub App Server-to-Server tokens (`ghs_`, `kingfisher.github.5`) via `DELETE /installation/token`. Note: `ghu_` (user-to-server) tokens cannot be self-revoked; they require the GitHub App's client credentials or manual revocation via GitHub Settings.
- Fixed GitHub Access Map failing for all token types due to `GitHubUser` struct field mismatch (`_id` vs API `"id"`).
- Viewer: replaced the Access Map tree view with a card-based layout showing identity, resource count, permission tags, and token details at a glance with expandable inline detail.
- Viewer: added per-finding Blast Radius section linking findings to their access map entries with an auto-generated risk rationale (critical/high/medium/low) based on credential status, resource count, and permission severity.
- Viewer: added two new report types — Risk Report (findings + blast radius per credential, for researchers/bug bounty) and Scan Report (executive summary + scan metadata + findings table, for defenders/tickets). Both support "Active credentials only" filtering.
- Viewer: redesigned the Access Map export report to match the Scan/Risk report quality with summary stats, per-identity cards, token details, and resource/permission grids.
- Viewer: added scan metadata bar (timestamp, target, duration, version) to the Dashboard view.

## [v1.82.0]
- Added Vercel credential rules for new token formats introduced February 2026: `vcp_` (personal access), `vci_` (integration), `vca_` (app access), `vcr_` (app refresh), `vck_` (AI Gateway API key). All use CRC32/Base62 checksum validation. Legacy 24-char format retained as `kingfisher.vercel.1`.
- Added revocation support for Vercel app tokens (`vca_`, `vcr_`) via `https://api.vercel.com/login/oauth/token/revoke`. Requires `VERCEL_APP_CLIENT_ID` (or `NEXT_PUBLIC_VERCEL_APP_CLIENT_ID`) and `VERCEL_APP_CLIENT_SECRET`.
- Fixed validate/revoke command generation to omit regex named captures (e.g., `BODY`, `CHECKSUM`) when they are not used by validation/revocation templates, so rules like Vercel no longer produce unnecessary `--var BODY=...` arguments.
- Fixed HTTP validation incorrectly marking valid credentials as inactive when response bodies exceeded 2048 bytes. Matchers (`JsonValid`, `WordMatch`, etc.) now run against the full response; only the stored preview remains truncated for reporting.
- Fixed validation flakiness under service rate limiting by retrying HTTP validations on 429/408 in addition to transient 5xx failures.
- Added optional validation rate limiting via `--validation-rps` (global) and repeatable `--validation-rps-rule <RULE_SELECTOR=RPS>` (per-rule override) for both `scan` and `validate`. Throttling now applies across built-in validator types (HTTP/gRPC plus AWS, GCP, Coinbase, MongoDB, Postgres, MySQL, JDBC, JWT, and Azure Storage). Rule selectors support the short form (for example, `github=2` matches `kingfisher.github.*`) with longest-prefix precedence when multiple selectors apply.
- Prevented transient HTTP validation failures (429/5xx) from being cached, avoiding cache poisoning that could suppress later successful validations in the same scan.
- Added `kingfisher.temporal.1` rule for Temporal Cloud API keys (namespace-scoped and user-scoped JWT formats) with Temporal-specific pattern matching.
- Added Temporal Cloud active credential validation via `GET https://saas-api.tmprl.cloud/cloud/current-identity` using bearer auth, so Temporal keys validate against provider APIs instead of generic OIDC discovery.
- Fixed JWT issuer normalization to treat bare host issuers (e.g. `iss: "temporal.io"`) as HTTPS URLs during discovery, avoiding low-level URL builder failures.
- Added `crates/kingfisher-rules/build.rs` to ensure embedded rule assets rebuild when files under `crates/kingfisher-rules/data` change.

## [v1.81.0]
- Fixed checksum-template evaluation for prefixed tokens by using explicit checksum/body captures in NPM, GitHub, Confluent, and GitLab rules.
- Updated references sections to rules with API documentation links.
- Updated Google OAuth credentials rule requirements so bundled client-id/client-secret examples pass `rules check` consistently.
- Added gRPC validation support for gRPC-only APIs via `validation: type: Grpc` (e.g., Modal administrative keys).

## [v1.80.0]
- Added `--full-validation-response` flag to include complete validation response bodies without truncation. By default, validation responses are still truncated to 512 characters for readability. When enabled, users can parse and present full validation responses as needed (e.g., for GitHub token validation responses that include user metadata beyond the first 512 characters).
- Improved AWS rule.
- Enhanced HTTP multi-step revocation extraction by allowing Liquid rendering in extractors; updated NPM rules accordingly.

## [v1.79.0]
- Added revocation support for SendGrid, Tailscale, MongoDB Atlas, Twilio, and NPM using multi-step (lookup ID then delete) pattern.
- Added new Sumo Logic rule with direct revocation support.
- Added `docs/TOKEN_REVOCATION_SUPPORT.md` with detailed revocation implementation guide and testing examples.
- Fixed AWS access key validation to support temporary/session keys (ASIA prefix) in addition to long-lived keys (AKIA prefix).
- Consolidated all validator implementations into the `kingfisher-scanner` crate to eliminate code duplication. Validators for AWS, Azure, Coinbase, GCP, JWT, JDBC, MongoDB, MySQL, Postgres, and HTTP are now maintained in a single location with proper feature gating.

## [v1.78.0]
- Added "Skipped Validations" counter to scan summary output to distinguish between validations that failed (HTTP errors, connection failures) and validations that were skipped due to missing preconditions (e.g., missing dependent rules). This provides better visibility into validation coverage for large scans.
- Improved error messages for `kingfisher validate` command when rules require dependent variables from `depends_on` sections. Now clearly explains which variables are needed and from which dependent rules they are normally captured.
- Fixed `validate_command` and `revoke_command` generation in scan output to include all required `--var` arguments for rules with `depends_on` sections (e.g., PubNub, Azure Storage). Commands now include dependent variables like `--var SUBSCRIPTIONTOKEN=<value>` or `--var AZURENAME=<value>`.
- Updated Azure Storage validation to use `AZURENAME` variable (matching the `depends_on_rule` configuration) with `STORAGE_ACCOUNT` maintained as a backward-compatible alias.
- Added internal `dependent_captures` field to match records to preserve variables from dependent rules through the validation pipeline for accurate command generation.
- Added `--tls-mode <strict|lax|off>` global flag to control TLS certificate validation behavior during credential validation:
  - `strict` (default): Full WebPKI certificate validation with trusted CA chains, hostname verification, and expiration checks
  - `lax`: Accept self-signed or unknown CA certificates, useful for database connections (PostgreSQL, MySQL, MongoDB) and services using private CAs (e.g., Amazon RDS)
  - `off`: Disable all TLS validation (equivalent to legacy `--ignore-certs`)
- Added rule-level `tls_mode` field allowing individual rules to opt into relaxed TLS validation when appropriate. Rules for PostgreSQL, MySQL, MongoDB, JDBC, and JWT now include `tls_mode: lax` by default.
- The `--ignore-certs` flag remains supported as a deprecated alias for `--tls-mode=off` for backward compatibility.
- Updated documentation to explain TLS validation modes and their security implications.
- Added comprehensive test coverage for TLS mode functionality including unit tests, integration tests, and rule configuration verification.
- Fixed deprecated `commit` stage name in `.pre-commit-hooks.yaml` to use `pre-commit` stage name, eliminating pre-commit framework warnings.

## [v1.77.0]
- Added `kingfisher revoke` subcommand for revoking leaked credentials directly with the provider.
- Added optional `revocation` section to rules to support credential revocation (currently supporting AWS, GCP, GitHub, GitLab, Slack, and Buildkite).
- Added `kingfisher validate` subcommand to validate credentials without running a full scan.
- Added `validate_command` and `revoke_command` fields to scan output (pretty, JSON, JSONL, BSON, SARIF formats) showing the exact `kingfisher validate` or `kingfisher revoke` command to run for each finding. The `validate_command` is included for all findings with validation support; `revoke_command` is included only for active credentials with revocation support. These fields are omitted when `--redact` is used since they contain the secret value.
- Updated the HTML report viewer to display validate and revoke commands in the Finding Details panel with copy-to-clipboard functionality.
- Refactored project into multiple crates for better modularity and maintainability.
- Ensured more CLI arguments are global and available across all subcommands.
- Added `kingfisher-auto` pre-commit hook that automatically downloads and caches the appropriate binary for your platform (no Docker or manual installation required).
- Added Husky integration support with `install-husky.sh` helper script and documentation fclearor Node.js projects.
- Added `kingfisher-pre-commit-auto.sh` and `kingfisher-pre-commit-auto.ps1` scripts for automatic binary download in Git hooks (Linux, macOS, Windows support).

## [v1.76.0]
- Fixed validation deduplication for rules with nested unnamed captures (e.g. `(?<REGEX>...(ABC|DEF)...)`) to use the primary capture for grouping, ensuring each unique match triggers a separate validation request.
- Added trace-level (`-vv`) logging for internal validation dedup keys and grouping to aid debugging.
- Switched compression dependencies to pure-Rust bzip2/lzma implementations and pared zip features to avoid C-based codecs for bz2/xz handling.

## [v1.75.0]
- Enhanced Access Map View: added fingerprint display, enabled searching by fingerprint, and implemented bidirectional navigation between Findings and Access Map nodes.
- Added Slack Access Map support with granular permissions in the tree view.
- Improved HTML report
- Improved several rules
- Added new rules for Apollo, Clay, CodeRabbit, Customer.io, Instantly, Vast.ai
- Skipped per-repository report writes when an output file is specified and emit a single aggregated report after multi-repository scans to preserve full output content in files.

## [v1.74.0]
- Added new rules: cursor, definednetworking, filezilla, harness, intra42, klingai, lark, mergify, naver, plaid, resend, retellai

## [v1.73.0]
- Will now prefer git history findings when identical secrets appear in both current files and git history (dedup only).
- Fixed report viewer to add support for opening JSONL.
- Add opt-in contributor repository enumeration for GitHub/GitLab `--git-url` scans with `--include-contributors`, plus `--repo-clone-limit` to cap repo cloning.
- Add `--git-clone-dir` to set the parent clone directory and `--keep-clones` to preserve cloned repos after scans.
- Added several new rules.
- Added configurable validation timeout and retry settings for `kingfisher scan`.

## [v1.72.0]
- Fixed deduplication for dependency-provider rules so dependent validations run per blob
- Updated Artifactory rule entropy and added new artifactory rule
- Aliased "kingfisher self-update" as "kingfisher update"
- Map SARIF result levels from rule confidence
- Added tag selection support to the bash and PowerShell install scripts.

## [v1.71.0]
- Improved Report Viewer layout
- Improved Salesforce rule

## [v1.70.0]
- Added `--staged` argument to support new `pre-commit` behavior and added integration coverage to ensure validated secrets block commits when used as pre-commit hook
- Added new rules for AWS Bedrock, Voyage.ai, Posthog, Atlassian
- Added an embedded web-based report and access-map viewer via `kingfisher view` subcommand that can load JSON or JSONL reports passed on the CLI (or upload them in the browser) 
- Updated Jira create to gouqi, which supports Jira api v2 and v3

## [v1.69.0]
- Reduced per-match memory usage by compacting stored source locations and interning repeated capture names.
- Stored optional validation response bodies as boxed strings to avoid allocating empty payloads and to streamline validator caches.
- Parallelized git cloning based on the configured job count and begin scanning repositories as soon as each clone finishes to reduce end-to-end scan times.
- Combined per-repository results into a single aggregate summary after scans complete.
- Added initial access-map support and report viewer html file. Currently beta features.

## [v1.68.0]
- Fixed Bitbucket authenticated cloning bug

## [v1.67.0]
- Added checksum to GitLab rule
- Fixed deduplication to consider rule identifiers so overlapping patterns are not merged before validation
- After scan summaries, emit the styled outdated-version notice to stderr when a newer release is available
- Reduced false positives across a number of rules
- Updated Summary to include scan date, kingfisher version ran, and latest kingfisher version available

## [v1.66.0]
- Updating to support Bitbucket App Passwords
- Improved boundaries for several rules
- Added more rules

## [v1.65.0]
- Skip reporting MongoDB and Postgres findings when their connection strings cannot be parsed, even when validation is disabled.
- Improve MySQL detection by broadening URI coverage and adding live validation that skips clearly invalid connection strings.
- Added a helper to truncate validation response bodies only at UTF-8 character boundaries to prevent panics during validation.

## [v1.64.0]
- Fixed a bug when using --redact, that broke validation
- Added JDBC rule with validator
- Filter out empty 'KF_BITBUCKET_*' environment values when constructing the Bitbucket authentication configuration so blank variables no longer override valid credentials

## [v1.63.1]
- Updated allocator

## [v1.63.0]
- Fixed bug when retrieving some finding values and injecting them as TOKENS in the rule templates
- Improved Datadog rule
- Improved AWS rule

## [v1.62.0]
- Added `pattern_requirements` checks to rules, providing lightweight post-regex character-class validation without lookarounds. See docs/RULES.md for detail
- Added an `ignore_if_contains` option to `pattern_requirements` to drop matches containing case-insensitive placeholder words, with tests covering the new behavior.
- Updated rules to adopt the new `pattern_requirements` support.
- Added checksum comparisons to `pattern_requirements`, new `suffix`, `crc32`, and `base62` Liquid filters, and verbose logging so mismatched checksums are skipped with context rather than reported as findings.
- Split GitHub token detections into fine-grained/fixed-format variants and enforce checksum validation for modern GitHub token families (PAT, OAuth, App, refresh) while preserving legacy coverage.
- Added a rule for Zuplo tokens.
- Added checksum calculation for Confluent, GitHub, and Zuplo tokens, which can drastically reduce false positive reports.
- Improved OpsGenie validation.
- Automatically enable `--no-dedup` when `--manage-baseline` is supplied so baseline management keeps every finding.
- This release is focused on further improving detection accuracy, before even attempting to validate findings.
- Updated GitHub Actions CI for Windows and buildwin.bat script

## [v1.61.0]
- Fixed local filesystem scans to keep `open_path_as_is` enabled when opening Git repositories and only disable it for diff-based scans.
- Created Linux and Windows specific installer script
- Updated diff-focused scanning so `--branch-root-commit` can be provided alongside `--branch`, letting you diff from a chosen commit while targeting a specific branch tip (still defaulting back to the `--branch` ref when the commit is omitted).
- Updated rules

## [v1.60.0]
- Removed the `--bitbucket-username`, `--bitbucket-token`, and `--bitbucket-oauth-token` flags in favour of `KF_BITBUCKET_*` environment variables when authenticating to Bitbucket.
- Added provider-specific `kingfisher scan` subcommands (for example `kingfisher scan github …`) that translate into the legacy flags under the hood. The new layout keeps backwards compatibility while removing the wall of provider options from `kingfisher scan --help`.
- Updated the README so every provider example (GitHub, GitLab, Bitbucket, Azure Repos, Gitea, Hugging Face, Slack, Jira, Confluence, S3, GCS, Docker) uses the new subcommand style.
- Legacy provider flags (for example `--github-user`, `--gitlab-group`, `--bitbucket-workspace`, `--s3-bucket`) still work but now emit a deprecation warning to encourage migration to the new `kingfisher scan <provider>` flow.
- Kept the direct `kingfisher scan /path/to/dir` flow for local filesystem / local git repo scans while adding a `--list-only` switch to each provider subcommand so repository enumeration no longer requires the standalone `github repos`, `gitlab repos`, etc. commands.
- Removed the legacy top-level provider commands (`kingfisher github`, `kingfisher gitlab`, `kingfisher gitea`, `kingfisher bitbucket`, `kingfisher azure`, `kingfisher huggingface`) now that enumeration lives under `kingfisher scan <provider> --list-only`.

## [v1.59.0]
- Fixed `kingfisher scan github …` (and other provider-specific subcommands) so they no longer demand placeholder path arguments before the CLI accepts the request.
- Fixed `kingfisher scan` so that providing `--branch` without `--since-commit` now diffs the branch against the empty tree and scans every commit reachable from that branch.
- Added rules for meraki, duffel, finnhub, frameio, freshbooks, gitter, infracost, launchdarkly, lob, maxmind, messagebird, nytimes, prefect, scalingo, sendinblue, sentry, shippo, twitch, typeform

- ## [v1.58.0]
- Added first-class Hugging Face scanning support, including CLI enumeration, token authentication, and integration with remote scans.
- Condensed GitError formatting to report the exit status and the first informative lines from stdout/stderr, producing concise git clone failure logs.
- Added support for scanning Google Cloud Storage buckets via `--gcs-bucket`, including optional prefixes and service-account authentication.
- Added `--skip-aws-account` (now accepting comma-separated values) and `--skip-aws-account-file` to bypass live AWS validation for known canary/honey-token account IDs without triggering alerts. Kingfisher now ships with several canary AWS account IDs pre-seeded in the skip list and now reports matching findings as "Not Attempted" with the "Response" containing "(skip list entry)" so it's clear that validation was intentionally skipped and why.
  
## [v1.57.0]
- Added inline ignore directive detection to treat suppression tokens anywhere on surrounding lines, including multi-line handling
- Added a `--no-ignore` CLI flag to disable inline directives when you need every potential secret reported
- Added: repeatable `--ignore-comment <TOKEN>` flag to reuse inline directives from other scanners (for example `NOSONAR`, `kics-scan ignore`, `gitleaks:allow`, etc)
- Respect user color settings in update messages by using the same color helper as the main reporter, ensuring consistent output and no ANSI codes on update check, when color is disabled

## [v1.56.0]
- Fixed tree-sitter scanning bug where passing --no-base64 caused errors to be printed when the file type couldn’t be determined

## [v1.55.0]
- Added first-class Azure Repos support, including CLI commands, enumeration, and documentation updates
- Improved performance of tree-sitter parsing
- Updated Windows build script to ensure static binary is produced

## [v1.54.0]
- Added first-class Gitea support, including CLI commands, environment-based authentication, documentation, and integration with scans and repository enumeration.
- Populate the finding path from git blob metadata so history-derived secrets display their file location instead of an empty path
- Replaced Match::finding_id’s SHA1-based hashing with a fast xxh3_64 digest that keeps IDs deterministic while eliminating a hot-path SHA1 dependency

## [v1.53.0]
- Added first-class Bitbucket support, including CLI commands, authentication helpers, documentation, and integration testing.

## [v1.52.0]
- Enabled ANSI formatting in the tracing formatter whenever stderr is attached to a terminal so colorized updater messages render correctly instead of showing escape sequences. 
- Added a new CLI flag, `--user-agent-suffix` to allow developers to append additional information to the user-agent
- Removed the unused --rlimit-nofile flag

## [1.51.0]
- Added diff-only Git scanning via `--since-commit` and `--branch`, including remote-aware ref resolution so CI jobs can pair `--git-url` clones with pull request branches

## [1.50.0]
- Added `--github-exclude` and `--gitlab-exclude` options to skip specific repositories when scanning or listing GitHub and GitLab sources, including support for gitignore-style glob patterns

## [1.49.0]
- Enabled MongoDB URI validation
- AWS + GCP validators now respect HTTPS_PROXY and share a consistent user agent across AWS, GCP, and HTTP validation
- Increase max-file-size default to 256 mb (up from 64 mb)
- Improved AWS rule

## [1.48.0]
- Improved error message when self-update cannot find the current binary
- Optimized memory usage via string interning and extensive data sharing
- Replaced quadratic match filtering with a per-rule span map, fixing missed secrets in extremely large files and improving scan performance
- Support scanning extremely large files by chunking input into 1 GiB segments with small overlaps, avoiding vectorscan buffer limits while preserving match offsets
- Always use chunked vectorscan, eliminating the slow regex fallback for blobs over 4 GiB
- Skip Base64 scanning for blobs over 64 MB to avoid a second pass over massive files
- Increased max-file-size default to 64 MB (up from 25 MB)

## [1.47.0]
- MongoDB validator now validates `mongodb+srv://` URIs with a fast timeout instead of skipping them
- Improved rules: github oauth2, diffbot, mailchimp, aws
- Added validation to SauceLabs rule
- Added rules: shodan, bitly, flickr
- Decode Base64 blobs and scan their contents for secrets while skipping short strings for performance. This has a small performance impact and can be disabled with `--no-base64`

## [1.46.0]
- Improved rules: AWS, pem
- Added rule for Ollama, Weights and Biases, Cerebras, Friendli, Fireworks.ai, NVIDIA NIM, together.ai, zhipu
- Added `self-update` command to update the binary independently. Now supports updating over homebrew managed binary
- MongoDB validator now checks `mongodb+srv://` URIs with fast-fail timeouts

## [1.45.0]
- Added `--repo-artifacts` flag to scan repository issues, gists/snippets, and wikis when cloning via `--git-url`
- Added rules for sendbird, mattermost, langchain, notion
- JWT validation hardened to reject alg:none by default (only allowed if explicitly configured), require iss for OIDC/JWKS verification, ensuring "Active Credential" means cryptographically verified and time-valid, not just unexpired
- Updated the Git cloning logic to include all refs and minimize clone output, allowing Kingfisher to analyze pull request and deleted branch history

## [1.44.0]
- Fixed issue with self-update on Linux
- Reverted the change to json and jsonl outputs by rule
- Added `--skip-regex` and `--skip-word` flags to ignore secrets matching custom patterns or skipwords

## [1.43.0]
- Added rules for clearbit, kickbox, azure container registry, improved Azure Storage key
- Grouped JSON and JSONL outputs by rule, restoring `matches` arrays in reports

## [1.42.0]
- Fixed pagination issue when calling gitlab api
- Expanded directory exclusion handling to interpret plain patterns as prefixes, ensuring options like --exclude .git also skip all nested paths
- Updated baseline management to track encountered findings and remove entries that are no longer present, saving the baseline file whenever entries are pruned or new matches are added
- Added rules for authress, clickhouse, codecov, contentful, curl, dropbox, fly.io, hubspot, firecrawl
- Internal refactoring of rule loader, git enumerator, and filetype guesser
- Improved language detection

## [1.41.0]
- Added support for scanning gitlab subgroups, with `kingfisher scan --gitlab-group my-group --gitlab-include-subgroups`
- Added rule for Vercel

## [1.40.0]
- Dropped the “prevalidated” flag from rule definitions and validation logic so every finding now flows through the standard active/inactive/unknown pipeline, simplifying rule configuration and preventing special‑case bypasses
- Improved Tailscale api key detectors

## [1.39.0]
- Added support for scanning Confluence pages via `--confluence-url` and `--cql`

## [1.38.0]
- `--quiet` now suppresses scan summaries and rule statistics unless `--rule-stats` is explicitly provided
- Added X Consumer key detection and validation

## [1.37.0]
- GitLab: Matched GitLab group repository listings to glab by only enumerating projects that belong directly to each group, without automatically traversing subgroups

## [1.36.0]
- Fixed GitHub organization and GitLab group scans when using `--git-history=none`
- JWT tokens without both `iss` and `aud` are no longer reported as active credentials

## [1.35.0]
- Remote scans with `--git-history=none` now clone repositories with a working tree and scan the current files instead of erroring with "No inputs to scan".
- Fixed issue where `--redact` did not function properly
- Fixed validation logic for clarifai rule

## [1.34.0]
- Use system TLS root certificates to support self-hosted GitLab instances with internal CAs
- Added new rule: Coze personal access token
- Updated Supabase rule to detect project url's and validate their corresponding tokens

## [1.33.0]
- Fixed header precedence so custom HTTP validation headers like `Accept` are preserved
- Added new Heroku rule

## [1.32.0]
- Added support for scanning AWS S3 buckets via `--s3-bucket` and optional `--s3-prefix`
- Added `--role-arn` and `--aws-local-profile` flags for S3 authentication alongside `KF_AWS_KEY`/`KF_AWS_SECRET`
- Added progress bar for scanning s3 buckets
- Refactored output reporting and formatting logic

## [1.31.0]
- New rules: Telegram bot token, OpenWeatherMap, Apify, Groq
- New OpenAI detectors added (@joshlarsen)
- Fixed bug that broke validation when using unnamed group captures

## [1.30.0]
- Fixed validation caching for HTTP validators to include rendered headers so inactive secrets no longer appear active.
- Removed pre-commit installation hook, due to bugs

## [1.29.0]
- Fixed issue when more than 1 named capture group is used in a rule variable
- Added a new liquid template filters: `b64dec`
- Added custom validator for Coinbase, and a Coinbase rule that uses it

## [1.28.0]
- Added support for scanning Slack

## [1.27.0]
- Added Buildkite rule
- Added support for scanning Docker images via `--docker-image`

## [1.26.0]
- Added rule for ElevenLabs
- Added support for scanning Jira issues via a given JQL (Jira Query Language)

## [1.25.0]
- Fixed GitLab authentication bug
- Added pre-commit and pre-receive installation hooks
- MongoDB validator now skips `mongodb+srv://` URIs and returns a message that validation was skipped
- Fixed noisy Baseten rule

## [1.24.0]
- Now generating DEB and RPM packages
- Now releasing Docker images, and updated README
- Added rule for Scale, Deepgram, AssemblyAI


## [1.23.0]
- Updating GitHub Action to generate Docker image
- Added rules for Diffbot, ai21, baseten
- Fixed supabase rule
- Added 'alg' to JWT validation output

## [1.22.0]
- Added rules for Google Gemini AI, Cohere, Stability.ai, Replicate, Runway, Clarifai
- Upgraded dependencies

## [1.21.0]
- Improved Azure Storage rule
- Added rule to detect TravisCI encrypted values
- Added baseline feature with `--baseline-file` and `--manage-baseline` flags
- Introduced `--exclude` option for skipping paths
- Added tests covering baseline and exclude workflow
- Added validation for JWT tokens that checks `exp` and `nbf` claims
- JWT validation performs OpenID Connect discovery using the `iss` claim and verifies signatures via JWKS
- Removed `--ignore-tests` argument, because the `--exclude` flag provides more granular functionality
- DigitalOcean rule update
- Adafruit rule update

## [1.20.0]
- Removed confirmation prompt when user provides --self-update flag
- Added support for HTTP request bodies in rule validation 
- Added new liquid-rs filters: HmacSha1, IsoTimestampNoFracFilter, Replace
- Added rules for mistral, perplexity
- Added validation for Alibaba rule
- Set GIT_TERMINAL_PROMPT=0 when cloning git repos

## [1.19.0]
- JSON output was missing committer name and email
- Fixed Gitlab rule which was incorrectly identifying certain tokens as valid

## [1.18.1]
- Restored --version cli argument
- Added test for the argument

## [1.18.0]
- Added rules for DeepSeek, xAI
- Removed branding
- Added NOTICE file

## [1.17.1]
- Fixed broken sourcegraph rule
- Added test to prevent this and similar issues

## [1.17.0]
- Updated README to give proper attribution to Nosey Parker!
- Added rules for sonarcloud, sonarqube, sourcegraph, shopify, truenas, square, sendgrid, nasa, teamcity, truenas, shopify
- Introduced `--ignore-tests` flag – skip files/dirs whose path resembles tests (`test`, `spec`, `fixture`, `example`, `sample`), reducing noise.
## [1.16.0]
- Fix: HTML detection now requires both HTML content-type and "<html" tag, fixing webhook false negatives
- Removed cargo-nextest installation during test running
- Added rules for 1password, droneci

## [1.15.0]
- Ensuring temp files are cleaned up
- Applying visual style to the update check output
- Fixed bug in --self-update where it was looking for the incorrect binary name on GitHub releases
- Rule cleanup

## [1.14.0]
- Fixed several malformed rules
- Now validating that response_matcher is present in validation section of all rules

## [1.13.0]
- Added new rules for Planetscale, Postman, Openweather, opsgenie, pagerduty, pastebin, paypal, netlify, netrc, newrelic, ngrok, npm, nuget, mandrill, mapbox, microsoft teams, stripe, linkedin, mailchimp, mailgun, linear, line, huggingface, ibm cloud, intercom, ipstack, heroku, gradle, grafana
- Added `--rule-stats` command-line flag that will display rule performance statistics during a scan. Useful when creating or debugging rules


## [1.12.0] 
- Added automatic update checks using GitHub releases.
- New `--self-update` flag installs updates when available
- New `--no-update-check` flag disables update checks
- Updated rules

## [1.11.0] 2025-06-21
- Increased default value for number of scanning jobs to improve validation speed
- Fixed issue where some API responses (e.g. GitHub's `/user` endpoint) include required fields like `"name"` beyond the first 512 bytes. Truncating earlier causes `WordMatch` checks to fail even for active credentials. Increased the limit to keep a larger slice of the body while still bounding memory usage.

## [1.10.0] 2025-06-20
- Updated de-dupe fingerprint to include the content of the match
- Updated Makefile
- Adding GitHub Actions

## [1.9.0] 2025-06-16
- Initial public release of Kingfisher
