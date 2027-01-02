---
title: "Why Kingfisher Is Fast Without Vectorscan"
description: "How Kingfisher uses SIMD filtering, lazy regex compilation and pack-ordered Git scanning to scan large repositories with bounded memory."
---

# Why Kingfisher Is Fast Without Vectorscan

Kingfisher uses a **pure-Rust SIMD scanning engine** in place of Vectorscan
and the remaining Nosey Parker code. It starts in milliseconds without an
on-disk rule cache. On Apple Silicon, the [CLI is 49% smaller](#cli-footprint-on-apple-silicon)
than in v2.25.0 and scans [TypeScript’s Git history](#git-history-throughput)
at **3.4 GB/s**.

## Why Vectorscan Was Retired

Vectorscan was originally inherited from Nosey Parker when multi-pattern SIMD regex
scanning in Rust was immature. As Kingfisher's rule catalog grew past 600 rules—and
especially after adopting upstream Betterleaks detectors—Vectorscan's trade-offs became a
net liability:

1. **Multi-second cold startup and `.vscdb` cache complexity.** Compiling 600+ patterns
   into a Vectorscan block database took several seconds on cold runs, forcing Kingfisher
   to persist native serialized `.vscdb` files on disk, validate directory ownership and
   CPU-feature compatibility, and expose cache-prewarming and pruning commands for CI and
   containers.
2. **State explosion on generic Betterleaks rules.** Alternation-heavy and weakly
   anchored rules frequently exceeded Vectorscan's NFA/DFA compile budgets, requiring
   proactive gating heuristics and regex rewrites just to make compilation succeed.
3. **FFI overhead with duplicate work.** Vectorscan reports match *endpoints*, not capture
   groups. Kingfisher still had to cross the C FFI boundary per blob, maintain per-thread
   native scratch arenas, and then invoke Rust regexes anyway to extract captures and
   evaluate rule filters.
4. **Heavy build, packaging, and binary footprint.** Shipping Vectorscan required CMake,
   C++ toolchains, Boost headers or checksum-verified prebuilt static archives per target,
   and MSYS2 workarounds on Windows, adding megabytes to every CLI binary and SDK wheel
   (`15.8–22.9 MB` in v2.24.0).

Retiring Vectorscan—and the remaining Nosey Parker code around it—eliminated the entire
C++ regex dependency and `.vscdb` lifecycle while unlocking a tighter, faster end-to-end
Rust architecture.

## Scanning Pipeline Overview

```mermaid
flowchart LR
    Pack[Pack-ordered gix mmap\n.idx OID reuse + delta cache] --> Gate[Stage 1: 6-lane dense\nAho-Corasick DFA]
    Gate --> Runs[Stage 2: 32-byte SIMD\nword/hex/Base64 blocks]
    Runs --> Windows[Stage 3: Tight Starts\nor merged Windows]
    Windows --> Meta[Stage 4: Lazy per-rule\nregex-automata MetaMatcher]
    Meta --> Filter[Stage 5: Cheap-first filters\nSecretPrefixPlan + LazyCaptures]
    Filter --> Post[Stage 6: Deferred helpers\nSafe-list + inline-ignore prechecks]
```

Almost all bytes in a repository never get past Stages 1–2. Only the tiny fraction of
blobs and byte ranges that satisfy every required literal and character-run constraint
ever execute a confirmation regex.

## 1. HIR-Driven Literal, Prefix, and Run Extraction

When Kingfisher loads rules (`crates/kingfisher-rules/src/gate.rs`), it parses each
rule's pattern once with `regex-syntax` into an High-Level Intermediate Representation
(HIR) tree—without compiling any confirmation regex automata—and extracts a sound
prefilter `Limits` record per rule:

- **Required literal conjunctions** (`keywords`, `anchors`, `co_anchors`): every byte
  string matched by the regex (ASCII-lowercased) is guaranteed to contain at least one
  literal from each extracted group. Under alternation, a group is kept only when *every*
  branch contributes a literal, so gating is mathematically sound (zero false negatives).
- **Exact prefix offsets (`Prefix`)**: rules starting with a fixed token prefix (such as
  `ghp_`, `AKIA`, `sk-`, or `xoxb-`) record exact start-offset bounds and following
  character-class masks so confirmation can run *anchored* at exact offsets rather than
  searching a window.
- **Character-run bounds (`word`, `hex`, `padded`, `WordEnd`)**: minimum contiguous
  token or hex run lengths and maximum byte/line span radii (`bytes`, `lines`).

Because HIR planning and Aho-Corasick construction do not compile 600+ full regex DFAs,
rule compilation finishes in milliseconds directly in memory—eliminating the need for a
serialized on-disk `.vscdb` rule cache.

## 2. Six-Lane Interleaved Dense Aho-Corasick DFA

All extracted literals across the active rule set are merged into one ASCII
case-insensitive Aho-Corasick DFA (`crates/kingfisher-core/src/gate.rs`). When the
reachable DFA states fit within `8,192` rows, Kingfisher packs transitions into a compact
16-bit table (`Box<[[u16; 256]]>`), storing the match indicator in the top bit
(`MATCH = 1 << 15`).

A naive DFA loop steps one byte at a time:

```text
state = table[state][byte[i]]   // next load cannot start until this load finishes
```

Every iteration stalls on L1/L2 cache load-to-use latency (typically 4–12 cycles),
leaving an out-of-order CPU's load ports mostly idle.

Kingfisher's `walk_dense` solves this by dividing every input buffer of at least
`6 * max(warm, 256)` bytes into **6 independent stripes** (up to 16 KiB per stripe),
priming lanes 1–5 over `warm = max_pattern_len - 1` overlap bytes, and stepping all 6
DFA states in lockstep:

```rust
left = rows[left as usize & mask][a[i] as usize];
s1   = rows[s1   as usize & mask][b[i] as usize];
s2   = rows[s2   as usize & mask][c[i] as usize];
s3   = rows[s3   as usize & mask][d[i] as usize];
s4   = rows[s4   as usize & mask][e[i] as usize];
s5   = rows[s5   as usize & mask][f[i] as usize];
if (left | s1 | s2 | s3 | s4 | s5) >= MATCH { ... }
```

This single loop delivers three major wins over Vectorscan on real repositories:

- **6× memory-level parallelism (MLP):** the CPU executes six independent table lookups
  concurrently, saturating load bandwidth instead of stalling on serial state chains.
- **One branch per 6 bytes:** a single bitwise OR tests all six lanes for the `MATCH`
  sign bit. On clean source code (>99.9% of bytes), that branch is predicted not-taken
  almost 100% of the time.
- **Zero FFI and zero per-blob setup:** the table is read-only, shared across all scan
  threads via `Arc`, and paired with bounded thread-local `Scratch` buffers that clear
  only the rule indices touched by the current blob (`O(hits)` instead of `O(rules)`).

## 3. 32-Byte SIMD Byte-Class and Base64 Run Summarization

Rules that require long hex or Base64/token runs—and Kingfisher's automatic Base64
secret decoder—share one vectorized pass (`crates/kingfisher-core/src/gate/runs.rs`)
built on portable `wide::u8x32` SIMD operations (compiling to NEON on ARM64 and
SSE2/AVX2 on x86_64):

- Each 32-byte chunk computes bitmasks for hex digits and token characters (`[A-Za-z0-9+/_-]`)
  in a handful of vector instructions.
- Maximal runs are summarized per 256-byte `Block` (`EncodingBlocks`), recording the
  longest hex run, longest token run, and trailing punctuation bitset.
- Base64 candidate extraction (`encoded_ranges`) reuses those same `EncodingBlocks` to
  skip blocks that cannot contain a 30+ byte encoded run, avoiding a second full-blob scan.

## 4. Tight Candidate Windows and Lazy `MetaMatcher` Confirmation

For every rule triggered by the gate, `Gate::scan_regions` emits one of two compact
search plans:

- **`Search::Starts(Vec<usize>)`**: sorted unique byte offsets where a prefix-anchored
  rule can attempt an immediate anchored confirmation match.
- **`Search::Windows(Vec<Range<usize>>)`**: merged, non-overlapping byte intervals
  bounded by the rule's HIR byte/line radius around matching anchors and qualifying
  256-byte run blocks.

Confirmation regexes (`regex_automata::meta::Regex`) live behind per-rule `OnceLock`
cells in `RulesDatabase` (`crates/kingfisher-rules/src/rules_database.rs`). A rule's
confirmation automaton is **never compiled** unless its gate actually fires during a scan.
In a typical repository, only a small subset of the 615 rules ever trigger, saving both
startup time and heap memory while keeping the full regex engine available for arbitrary
upstream Betterleaks patterns without needing special-case regex rewrites.

## 5. Cheap-First Confirmation and Betterleaks v2 Short-Circuiting

When a confirmation regex *does* match, Kingfisher avoids doing expensive work on
candidates that cheap checks can reject first:

- **Gate-proven keyword bypass (`gate_satisfies_keywords`)**: if the SIMD gate already
  proved that a rule's Betterleaks `keywords` matched inside the blob, the confirmation
  path skips re-scanning the blob for those keywords.
- **Cost-tiered Betterleaks v2 `filter` execution (`SecretPrefixPlan`)**: Betterleaks
  v2 Expr `filter` programs (`crates/kingfisher-rules/src/betterleaks_filter.rs`) reorder
  disjunctive prefix/literal checks ahead of regexes and compute entropy, enclosing line
  slices, and capture-group maps (`LazyCaptures`) strictly on demand.
- **Deferred hidden-helper confirmation**: multi-part credentials (such as an API key plus
  a nearby secret or endpoint) skip confirming hidden helper rules on blobs where no
  dependent primary rule matched, and prune helper checks with windowed byte bounds.
- **SIMD safe-list and inline-ignore prechecks**: `SAFE_LIST_PREFILTER`
  (`src/safe_list.rs`) guards built-in placeholder regexes behind an Aho-Corasick
  prefilter, and `InlineIgnoreIndex` (`crates/kingfisher-scanner/src/context/inline_ignore.rs`)
  checks the raw blob for ignore-directive literals before building a line-offset table.

## 6. Pack-Ordered Parallel Git History Scanning

Reading blobs in commit order can cause random reads across pack files and
repeated decompression of the same Git objects. Kingfisher reduces both costs.

- **Pack order**. Workers read reachable blobs in 16 MiB regions of memory-mapped
  Git packs to keep reads sequential.
- **Shared delta bases**. Many revisions can refer to the same compressed object.
  Tree planning and blob scanning each use a 9 MiB cache per worker and eight
  shared 6 MiB shards. The tree cache is released before blob scanning.
- **Wide directories**. A worker keeps one previous directory listing between
  128 KiB and 4 MiB per batch. At the same path, it skips a group of entries only
  if their names, modes and object IDs match byte for byte. New or changed
  entries still go through normal path filtering and commit attribution.
- **SIMD decompression**. The release build compiles `zlib-rs` and `sirocco` at
  `opt-level = 3`.
- **Borrowed blobs**. The matcher reads the decoded buffer directly and reuses
  the Git object ID from the pack index, avoiding a copy and another hash.

## 7. Memory and binary size

The release profile in `Cargo.toml` optimizes most code for size and selects
higher optimization levels for measured scan hotspots.

- **Release defaults**. Kingfisher uses `opt-level = "z"`, fat LTO,
  `codegen-units = 1`, `panic = "abort"` and symbol stripping.
- **Scan throughput**. The release profile uses `opt-level = 2` for
  `kingfisher-core` and `aho-corasick`. It uses `opt-level = 3` for
  `regex-automata`, `memchr`, `wide`, `xxhash-rust`, `crc32fast`, `zlib-rs`,
  `sirocco` and `mimalloc`.
- **Dependencies**. The CLI uses synchronous `std::thread` pools and
  `ureq` with `rustls` and `aws-lc-rs`. The normal dependency graph has
  **149 distinct crate names on macOS arm64** and **153 on both Windows targets**.
- **Windows exception handling**. Both Windows builds preserve SEH unwind tables
  and use safe identical code folding. The x64 build omits forced machine outlining
  to avoid invalid SEH epilogues.
- **Bounded memory**. Kingfisher uses `mimalloc` to reduce allocation contention,
  releases oversized thread-local buffers and caps the size of pack-file delta caches.

## Measured Results

### CLI footprint on Apple Silicon

The uncompressed macOS arm64 executable shrank **49%** from 16,209,040 bytes
in v2.25.0 to 8,248,960 bytes in v2.26.0. The normal
dependency graph fell from 361 to 149 distinct crate names (**59% fewer**),
including the CLI itself. The count excludes build and development dependencies
and counts multiple versions of the same crate once. Reproduce it in each checkout.

```bash
cargo tree --locked -p kingfisher-bin --target aarch64-apple-darwin -e normal --prefix none |
  awk '{print $1}' | sort -u | wc -l
```

### Offline log redaction

[Use `kingfisher redact`](../usage/basic-scanning.md#redact-a-saved-log) to process a log of
any size one line at a time. By default, `--stream` runs across bounded parallel
worker threads (`--jobs 0`, auto-scaled up to 16 workers) over 256 KiB line-aligned
chunks, combining chunk-level 6-lane SIMD prefiltering (`Gate::scan_regions_into`)
and bounded per-worker regex caches (`RuleScratch`) while preserving exact line
order and immediate live-pipe flushing. Kingfisher made 65,536 replacements in a
1 GiB file with a synthetic token every 128 lines and 1,048,576 with a token every
eight lines.

**Default parallel streaming (Apple M4 Max, macOS 27.2.1, `--jobs 0`).**

| Workload | Median time | Throughput | Peak RSS |
| --- | ---: | ---: | ---: |
| 1 GiB file, token every 128 lines | 0.29 s | 3,475.89 MiB/s | 68.5 MiB |
| 1 GiB file, token every 8 lines | 0.43 s | 2,361.23 MiB/s | 68.0 MiB |
| 32 MiB pipe, 1 in 8 varied | 0.11 s | 286.09 MiB/s | 72.2 MiB |
| 16 MiB pipe, every line varied | 0.14 s | 114.57 MiB/s | 73.2 MiB |
| Live-pipe round trip (first / warm p50 / warm p95) | 80.5 ms / 30 µs / 35 µs | — | — |

**Single-threaded baseline (`--jobs 1`) across four platforms.**

| 1 GiB file | macOS arm64 | macOS x64 | Linux x64 | Windows x64 |
| --- | ---: | ---: | ---: | ---: |
| Token every 128 lines | 1.44 s | 5.67 s | 2.81 s | 2.49 s |
| Token every 8 lines | 4.39 s | 13.86 s | 10.97 s | 7.40 s |
| Peak memory | 55.1 MiB | 52.4 MiB | 65.4 MiB | 57.3 MiB |

**Throughput in MiB/s.** Each log line is 128 bytes. Most tests repeat one synthetic
GitHub token. The rows marked “varied” use a different token at each occurrence.
The pipe tests send data through stdin and redirect stdout to a file. The file tests
use `--output`.

| Input | Token frequency | macOS arm64 | macOS x64 | Linux x64 | Windows x64 |
| --- | --- | ---: | ---: | ---: | ---: |
| 16 MiB pipe | Every line, varied | 21.52 | 6.26 | 7.40 | 13.60 |
| 32 MiB pipe | Clean | 238.91 | 110.37 | 90.54 | 161.93 |
| 32 MiB pipe | 1 in 8 | 138.14 | 48.63 | 50.42 | 89.63 |
| 32 MiB pipe | 1 in 8, varied | 104.42 | 35.64 | 37.27 | 68.28 |
| 64 MiB pipe | 1 in 128 | 348.07 | 154.68 | 139.56 | 208.18 |
| 64 MiB pipe, resilient | 1 in 128 | 337.10 | 155.49 | 138.22 | 206.10 |
| 64 MiB file | 1 in 128 | 343.42 | 151.92 | 140.77 | 235.43 |
| 1 GiB file | 1 in 128 | 711.62 | 180.75 | 363.82 | 411.57 |
| 1 GiB file | 1 in 8 | 233.41 | 73.87 | 93.33 | 138.37 |

Kingfisher scans complete lines together in line-aligned chunks, prefilters
candidate blocks with its 6-lane SIMD gate, and confirms matches on each
candidate line using bounded worker-local regex caches. When a token repeats,
Kingfisher can reuse checks that depend only on its value. It checks the
surrounding text again on each line.

**Live logs (single-threaded baseline across four platforms).** The latency test starts five processes in sequence. For each process,
it sends one line with a token and waits for the redacted output before sending
the next line. The first line includes startup and rule loading. The remaining
200 lines per process measure round trips with the rules already loaded.

| Round trip | macOS arm64 | macOS x64 | Linux x64 | Windows x64 |
| --- | ---: | ---: | ---: | ---: |
| First line, median | 86.9 ms | 198.5 ms | 289.5 ms | 112.9 ms |
| Subsequent lines, median | 17 µs | 30 µs | 30 µs | 35 µs |
| Subsequent lines, 95th percentile | 23 µs | 63 µs | 38 µs | 36 µs |

Each throughput result uses the median elapsed time of three runs of Kingfisher
2.26.0 with the default rules and warm filesystem caches. Timing includes startup,
reading, matching and buffered writes. The benchmark verifies every output byte
after timing. Peak memory is the highest resident set size across both 1 GiB
workloads, measured as peak working set on Windows. Longer lines, more active
rules and numbered replacements can require more memory.

<small>All four release builds used Rust 1.101.0. We ran macOS 27.2.1 on an Apple
M4 Max (16 cores, 48 GiB) and macOS 15.8.3 on an Intel Mac mini (Core i7-8700B,
6 cores, 32 GiB). Both EC2 virtual machines used Intel Xeon Platinum 8375C
processors. Ubuntu 22.04 used 4 vCPUs (m6i.xlarge, musl build) and Windows
Server 2022 used 16 vCPUs (m6i.4xlarge, MinGW build).</small>

#### Reproduce the measurements

Run the benchmark from the repository root with a release build. Linux requires
GNU time in `PATH`. On Windows, use native Python and the path to `kingfisher.exe`.
See `scripts/benchmarks/README.md` for all workloads.

```bash
python3 scripts/benchmarks/redact.py target/release/kingfisher --mode file --mib 1024
python3 scripts/benchmarks/redact.py target/release/kingfisher --mode file --mib 1024 --every 8
python3 scripts/benchmarks/redact.py target/release/kingfisher --mode pipe --mib 32 --every 8 --vary-tokens
python3 scripts/benchmarks/redact.py target/release/kingfisher --latency --repeats 5
```

### Git history throughput

These three Git histories account for most of the scan time in the
[nine-repository benchmark](../reference/comparison.md#runtime-comparison-seconds).
Kingfisher 2.26.0 ran five detection-only scans per repository on an Apple M4 Max.
Throughput is decoded input divided by the unrounded median wall time. Peak RSS is the
highest resident memory use across the five scans.

| Repository | Blobs | Decoded input | Median time | Throughput | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| GitLab | 1,933,608 | 161.02 GB | 45 s | 3.60 GB/s | 1.79 GB |
| Linux | 3,219,596 | 135.64 GB | 42 s | 3.26 GB/s | 2.41 GB |
| TypeScript | 605,638 | 48.17 GB | 14 s | 3.40 GB/s | 2.30 GB |

## Profiling Rules With `--rule-stats`

When authoring custom rules or updating upstream Betterleaks imports, run a release scan
with `--rule-stats` to inspect per-rule confirmation counts and slowest/average matching
and filter times:

```bash
kingfisher scan /path/to/repo --no-validate --rule-stats --format json --output /dev/null
```

Any rule with weak literal anchors or expensive regex backtracking immediately stands out
in the per-rule timing summary.

## Compatibility With Legacy Rule-Cache Flags

Because the pure-Rust SIMD gate compiles in memory in milliseconds, Kingfisher no longer
writes or reads on-disk `.vscdb` rule databases. Existing CLI flags (`--no-rule-cache`,
`--rule-cache-dir`, `KF_RULE_CACHE_DIR`, `--prune-rule-cache`), `kingfisher.yaml`
`rules.cache` / `rules.cache_dir` keys, `kingfisher rules compile-cache`, and SDK
`Rules(cache=..., cache_dir=...)` options remain accepted for backward compatibility.
`kingfisher rules prune-cache` and `--prune-rule-cache` continue to clean up legacy
`.vscdb` files left behind by older releases.

## Related Documentation

- [Architecture](../reference/architecture.md) — crate boundaries, matcher stages, and SDK embedding.
- [Benchmarks & Comparison](../reference/comparison.md) — published cross-scanner comparisons.
- [Advanced Configuration](../usage/advanced.md) — tuning `--jobs`, decoding, and exclusions.
- [Rule Authoring](../rules/overview.md) — writing fast, well-anchored YAML and Betterleaks TOML rules.
