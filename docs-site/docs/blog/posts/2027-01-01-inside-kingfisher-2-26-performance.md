---
date: 2027-01-01
slug: inside-kingfisher-2-26-performance
title: "3.6 GB/s in an 8 MB Binary: Inside Kingfisher 2.26.0's Pure-Rust Rewrite"
description: >
  How Kingfisher 2.26.0 retired Vectorscan and Nosey Parker, cut its dependency
  graph by 59% and binary size to ~8–10 MB without UPX, and scanned nine major
  Git histories 14× faster than Gitleaks and TruffleHog OSS.
categories:
  - Features
tags:
  - performance
  - benchmarks
  - rust
  - simd
  - architecture
---

# 3.6 GB/s in an 8 MB Binary: Inside Kingfisher 2.26.0's Pure-Rust Rewrite

Every security engineer has watched the same slow-motion horror movie in CI.

A fresh build runner spins up, downloads a 180 MB secret scanner, warms up a
native regex cache, and starts chewing through a ten-year-old monorepo. Five
minutes later, developers are staring at a yellow status check, the build queue
is backing up, and someone in Slack politely asks:

> *"Hey, could we maybe turn secret scanning off on pull requests? Just until
> after the release?"*

Nothing kills a secret-scanning program faster than friction. Speed, cold-start
time, and binary footprint aren't benchmark vanity metrics—they decide whether
defenders can run a scanner on every laptop, every ephemeral CI runner, and
every container image, or whether it gets quietly demoted to a neglected
Sunday-night cron job.

With **Kingfisher 2.26.0**, we finished retiring both **Vectorscan** and the
last remaining **Nosey Parker** code in favor of a pure-Rust SIMD engine and a
lean synchronous runtime. The result is faster than any Kingfisher release
before it, carries **59% fewer dependencies**, ships at **8.2–10.2 MB** on
macOS and Linux with zero UPX packing, and scans multi-million-blob Git
histories at over **3 GB/s**.

<!-- more -->

## The scoreboard first

Let's start with what changed on real repositories. Using the same Apple M4 Max
test machine and matching Git revisions from our
[published nine-repository benchmark](../../reference/comparison.md#runtime-comparison-seconds)
(median of five detection-only trials per repository), here is how Kingfisher
2.26.0 stacks up against Gitleaks 8.30.1, TruffleHog OSS 3.100.0, and
Kingfisher 2.20.0:

| Repository | Kingfisher 2.26.0 | TruffleHog 3.100.0 | Gitleaks 8.30.1 | Kingfisher 2.20.0 |
| --- | ---: | ---: | ---: | ---: |
| `croc` | `<1 s` | 3 s | 2 s | `<1 s` |
| `rails` | 2 s | 21 s | 25 s | 5 s |
| `ruby` | 7 s | 102 s | 47 s | 18 s |
| `gitlab` | 45 s | 463 s | 727 s | 84 s |
| `django` | 1 s | 372 s | 20 s | 4 s |
| `lucene` | 4 s | 87 s | 50 s | 11 s |
| `mongodb` | 8 s | 223 s | 161 s | 17 s |
| `linux` | 42 s | 626 s | 589 s | 87 s |
| `typescript` | 14 s | 145 s | 178 s | 20 s |
| **Sum of medians** | **122 s (2m 2s)** | 2,042 s (34m 2s) | 1,799 s (29m 59s) | 247 s (4m 7s) |

![Median detection-only runtime for Kingfisher 2.26.0, TruffleHog 3.100.0 and Gitleaks 8.30.1](../../assets/images/runtime-comparison.png)

Across all nine histories:

- **93.2% less time than Gitleaks 8.30.1** and **94.0% less time than
  TruffleHog OSS 3.100.0**—a **14.2× median speedup** over both scanners.
- **50.5% less time than Kingfisher 2.20.0** (**2.29× median speedup**), even
  while Kingfisher's selected rule set grew from **502 to 615 rules**.
- **Multi-gigabyte-per-second throughput on real histories:** Kingfisher
  decoded and scanned GitLab's 1.93 million blobs (**161.02 GB**) in 45 seconds
  (**3.60 GB/s**, 1.79 GB peak RSS), Linux's 3.22 million blobs (**135.64 GB**)
  in 42 seconds (**3.26 GB/s**, 2.41 GB peak RSS), and TypeScript's 605,638
  blobs (**48.17 GB**) in 14 seconds (**3.40 GB/s**, 2.30 GB peak RSS).

### A quick, grateful note on Nosey Parker

Early versions of Kingfisher inherited Vectorscan and Nosey Parker code, and we
remain genuinely thankful to the Praetorian and Nosey Parker maintainers for
their open-source work—it gave Kingfisher a huge head start when we needed one.
As of 2.26.0, Kingfisher no longer uses any Nosey Parker code or Vectorscan.
For readers curious how the new pure-Rust engine compares against that lineage,
in our separate nine-repository comparison Kingfisher 2.26.0 beat Nosey Parker
0.24.0 on all nine repos and finished **72.6% faster overall** (**122 s vs.
445 s / 7m 25s**), even with archive extraction and Base64 decoding turned on.

### Faster *and* quieter when validation is on

Raw regex throughput isn't the whole story when live validation is enabled. In
our separate proxy-blocked validation test across those same nine repositories
(where every outbound request was stopped at the proxy), Kingfisher made **1**
outbound HTTPS CONNECT attempt total. TruffleHog OSS made **17,847**. In our
live validation comparison on `gitlab`, TruffleHog also reported six verified
findings for a public read-only Algolia search key under its admin-key
detector, while Kingfisher reported zero. Fewer noisy candidates entering
validation means less rate-limit drama and far fewer false alarms for responders.

## Why 2.26.0 is so much faster

"We rewrote it in Rust" is a fun meme, not an engineering explanation. The real
speedup came from fixing five concrete bottlenecks that Vectorscan and naive
Git history walkers couldn't escape.

### 1. Goodbye multi-second cold starts and `.vscdb` caches

Compiling 600+ regexes into a Vectorscan block database took seconds on a cold
run, which forced Kingfisher to serialize native `.vscdb` cache files onto disk
and forced operators to babysit cache mounts in CI.

Kingfisher 2.26.0 parses each rule's regex once with `regex-syntax` into its
High-Level Intermediate Representation (HIR) without compiling any full
confirmation automata up front. From the HIR, it extracts sound required
literal conjunctions, exact prefix offsets (`ghp_`, `AKIA`, `sk-`, `xoxb-`),
and character-run bounds. Because building the prefilter doesn't compile 600+
full regex DFAs, **startup finishes in memory in milliseconds**.

You no longer need `.vscdb` cache volumes in CI or Docker images (legacy flags
like `--no-rule-cache` and `kingfisher rules prune-cache` remain accepted so
existing scripts don't break).

### 2. Six-lane interleaved SIMD Aho-Corasick DFA

All extracted literals across the active rules are compiled into a single
ASCII case-insensitive Aho-Corasick DFA. When the state table fits within
8,192 rows, Kingfisher packs it into a compact 16-bit table with a match flag
in the high bit.

Here's the catch with a textbook DFA loop:

```text
state = table[state][byte[i]]   // the CPU can't start byte[i+1] until this load finishes
```

Every single byte stalls waiting on L1/L2 cache latency while the CPU's other
load ports sit around twiddling their thumbs.

Kingfisher breaks that serial dependency by slicing each buffer into **six
independent stripes** (with overlap priming across boundaries) and stepping
all six DFA states together in lockstep:

```rust
left = rows[left as usize & mask][a[i] as usize];
s1   = rows[s1   as usize & mask][b[i] as usize];
s2   = rows[s2   as usize & mask][c[i] as usize];
s3   = rows[s3   as usize & mask][d[i] as usize];
s4   = rows[s4   as usize & mask][e[i] as usize];
s5   = rows[s5   as usize & mask][f[i] as usize];
if (left | s1 | s2 | s3 | s4 | s5) >= MATCH { ... }
```

That gives the CPU **6× memory-level parallelism** and **one branch per six
bytes**. On clean source code—well over 99.9% of bytes in any real repo—that
single bitwise-OR branch predicts not-taken almost every time, with zero C FFI
overhead and thread-local scratch buffers that clear only the rule indices
touched by the current blob.

### 3. One 32-byte SIMD pass shared with Base64 decoding

For rules that need long hex or Base64/token runs, Kingfisher runs a single
portable `wide::u8x32` pass (NEON on ARM64, SSE2/AVX2 on x86_64) that
summarizes longest hex and token runs per 256-byte block. Kingfisher's
automatic Base64 decoder reuses those exact same block summaries to skip
sections that cannot possibly hold a 30+ byte encoded run, instead of scanning
the blob twice.

### 4. Lazy per-rule regexes and cheap-first filters

Vectorscan only reported match endpoints, so Kingfisher still had to cross FFI
and run Rust regexes afterward to extract captures and filters. Now, when the
SIMD gate fires, it hands the confirmation stage either exact start offsets
(`Search::Starts`) for prefix-anchored tokens or tight merged byte windows
(`Search::Windows`).

Even better: each rule's `regex-automata` `MetaMatcher` sits behind a lazy
`OnceLock`. If a rule's gate never fires on a repository, **its confirmation
regex is never compiled and never allocates a single byte of DFA memory**.
When a rule does fire, Betterleaks v2 `filter` expressions evaluate cheap
prefix checks before touching entropy, line slices, or capture maps, and
hidden helper rules only confirm when a dependent primary rule actually
matched.

### 5. Pack-ordered pure-Rust Git streaming (`gix`)

Walking Git history commit by commit turns packfiles into random disk I/O and
repeatedly decompresses the same delta bases. Instead, Kingfisher's `gix`
scanner decodes reachable blobs sequentially in **16 MiB `mmap` pack regions**,
reuses pack `.idx` object IDs directly on borrowed buffers without cloning or
re-hashing, bounds delta-base caches tightly (9 MiB per worker plus eight
shared 6 MiB shards), and compiles `zlib-rs` and `sirocco` at `opt-level = 3`.

Bonus operational perk: local history scanning, staged checks, and HTTPS
cloning are pure Rust—your CI container doesn't even need a `git` binary
installed.

## Half the binary, 59% fewer dependencies, zero UPX tricks

Performance wasn't the only thing that went on a diet. By moving the CLI to a
synchronous pure-Rust runtime (`std::thread` pools, `crossbeam-channel`, and
`ureq` + `rustls` + `aws-lc-rs`) and letting go of Vectorscan's C++ toolchain
and heavyweight async stacks, Kingfisher's normal dependency graph dropped by
**59%**—from **361 distinct crates down to 149** on Apple Silicon (153 on
Windows).

Every single release binary shrank dramatically, **without using UPX**. Here
are the extracted executable sizes in decimal MB (1 MB = 1,000,000 bytes) from
our [binary size comparison](../../reference/comparison.md#binary-size-comparison):

| Platform | Kingfisher 2.26.0 | Gitleaks 8.30.1 | TruffleHog 3.100.2 | TruffleHog unpacked (`upx -d`) |
| --- | ---: | ---: | ---: | ---: |
| Linux x64 | **10.2 MB** | 22.0 MB | 38.1 MB (UPX) | 129.3 MB |
| Linux arm64 | **8.3 MB** | 20.8 MB | 32.2 MB (UPX) | 119.3 MB |
| macOS x64 | **10.0 MB** | 22.4 MB | 189.3 MB | — |
| macOS arm64 | **8.2 MB** | 21.3 MB | 178.9 MB | — |
| Windows x64 | **11.6 MB** | 22.6 MB | 185.2 MB | — |
| Windows arm64 | **9.9 MB** | 21.1 MB | 171.9 MB | — |

![Executable sizes for Kingfisher, Gitleaks and TruffleHog on Linux, macOS and Windows](../../assets/images/binary-size-comparison.png)

On Apple Silicon, Kingfisher shrank **49%** compared to v2.25.0 (16.2 MB →
8.2 MB). Across all six platforms, it is **49–61% smaller than Gitleaks 8.30.1**
and **73–74% smaller than UPX-packed Linux TruffleHog** (and over **93%
smaller** than unpacked TruffleHog). Every ARM64 build sits **under 10 MB**,
and Linux/macOS x64 sit right at **10.0–10.2 MB**.

Skipping UPX isn't just purism. Because Kingfisher achieves that footprint
through compiler and linker engineering (`opt-level = "z"` by default, fat LTO,
and targeted `opt-level = 2/3` overrides only for hot scanning crates), the OS
maps the binary straight into memory without a runtime decompression stub—and
without making corporate endpoint-detection tools squint suspiciously at a
self-unpacking executable.

## Three reusable defender patterns this unlocks

So what can you actually *do* differently now that the scanner is ~8–10 MB,
starts in milliseconds, and scans at gigabytes per second?

### 1. Drop cache volumes and `git` from minimal CI containers

If your CI pipeline used to mount a persistent `.vscdb` cache volume or run
`kingfisher rules compile-cache` during image builds, you can delete that glue
code. A bare container with just the single `kingfisher` binary can clone over
HTTPS and scan full history immediately:

```bash
kingfisher scan github --organization acme \
  --format json --output kingfisher-report.json --redact
```

### 2. Profile your own rules and repos with `--rule-stats`

Whenever you add a custom detector or wonder why one particular repo takes
longer than its peers, run a quick profiling pass with `--rule-stats`:

```bash
kingfisher scan ./my-repo --no-validate --rule-stats \
  --format json --output /dev/null
```

Kingfisher prints per-rule confirmation counts alongside average and slowest
filter timings. Any custom regex with weak literal anchors or heavy matching
work jumps straight to the top of the table before you roll it out to the whole
engineering org.

### 3. Stay comfortable on tiny runners with `--jobs` and `--disk-offload`

On small 2–4 GiB CI containers or multi-hundred-repository sweeps, pair
bounded concurrency with `--disk-offload` so completed repositories spill their
accumulated findings to temporary disk instead of piling up in RAM:

```bash
kingfisher scan /path/to/repos --scan-nested-repos \
  --jobs 4 --disk-offload --redact --format json --output sweep.json
```

---

Want to dig deeper into the engine internals or reproduce every chart above on
your own hardware? Read
[Why Kingfisher Is Fast Without Vectorscan](../../reference/performance.md),
explore the full [Published Benchmarks](../../reference/comparison.md), or
compare workflows side by side in
[Kingfisher vs Gitleaks](../../comparisons/kingfisher-vs-gitleaks.md) and
[Kingfisher vs TruffleHog](../../comparisons/kingfisher-vs-trufflehog.md).
