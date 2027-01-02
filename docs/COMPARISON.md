# Kingfisher Capabilities and Open-Source Comparisons

[← Back to README](../README.md)

For a decision guide, read [Kingfisher vs Gitleaks](../docs-site/docs/comparisons/kingfisher-vs-gitleaks.md)
or [Kingfisher vs TruffleHog](../docs-site/docs/comparisons/kingfisher-vs-trufflehog.md).
The [scanner selection guide](../docs-site/docs/comparisons/index.md) covers validation,
access mapping, revocation, and application embedding.

## Runtime Comparison (seconds)

Across nine Git histories, total scan time fell from 247 seconds (4m 7s) in
Kingfisher 2.20.0 to **122 seconds (2m 2s)** in 2.26.0 (**50.5% less time**).
All nine repositories scanned faster, with a **2.29× median speedup**.

Each value is the median of five detection-only trials. Kingfisher 2.26.0 ran on
December 31, 2026. The other columns use November 20, 2026 measurements on the
same machine and matching Git revisions. We rechecked the saved timings, HEADs,
ref digests and working-tree status. See [commands and individual trials](benchmark/README.md#published-results).

| Repository | Kingfisher 2.26.0 | TruffleHog 3.100.0 | Gitleaks 8.30.1 | Kingfisher 2.20.0 |
|---|---:|---:|---:|---:|
| croc | <1 | 3 | 2 | <1 |
| rails | 2 | 21 | 25 | 5 |
| ruby | 7 | 102 | 47 | 18 |
| gitlab | 45 | 463 | 727 | 84 |
| django | 1 | 372 | 20 | 4 |
| lucene | 4 | 87 | 50 | 11 |
| mongodb | 8 | 223 | 161 | 17 |
| linux | 42 | 626 | 589 | 87 |
| typescript | 14 | 145 | 178 | 20 |
| **Sum of medians** | **122 (2m 2s)** | 2,042 (34m 2s) | 1,799 (29m 59s) | 247 (4m 7s) |

Times under one second appear as `<1`. Other times round to the nearest second.
Totals and percentages use the unrounded medians.

Kingfisher 2.26.0 finished ahead of Gitleaks and TruffleHog OSS on all nine
repositories. It took **93.2% less time than Gitleaks** and **94.0% less than
TruffleHog OSS** overall. Arrows show the time saved
against the faster of those two scanners for each repository.

![Median detection-only runtime for Kingfisher 2.26.0, TruffleHog 3.100.0 and Gitleaks 8.30.1](./runtime-comparison.png)

These timings measure end-to-end scans with the default detectors for each version.
Kingfisher selected 615 rules in 2.26.0 and 502 in 2.20.0. Git enumeration, filtering
and archive handling affect coverage. All 45 new scans completed without partial
or failed repositories. In the November session, TruffleHog logged localized Git
date and compressed-stream errors. One GitLab trial was repeated after disk space
was restored. The Linux checkout had pre-existing changes.

### Validated/Verified Findings Comparison

These historical counts come from a separate run with live credential checks. Gitleaks has
no live validation, so its verified counts are **N/A**.

| Repository | Kingfisher Validated | TruffleHog Verified | Gitleaks Verified |
|------------|----------------------|---------------------|-------------------|
| croc | 0 | 0 | N/A |
| rails | 0 | 0 | N/A |
| ruby | 0 | 0 | N/A |
| gitlab | **0** | **6** | N/A |
| django | 0 | 0 | N/A |
| lucene | 0 | 0 | N/A |
| mongodb | 0 | 0 | N/A |
| linux | 0 | 0 | N/A |
| typescript | 0 | 0 | N/A |

TruffleHog reported the same Algolia key across six GitLab commits under its admin-key
detector; the key is a public read-only search key used by the GraphQL Ruby docs site.

### Network Requests Comparison

In a separate November 20, 2026 run, Kingfisher 2.20.0 and TruffleHog 3.100.0
each scanned every repository once with validation enabled and update checks
disabled. The proxy **blocked outbound requests** with HTTP 403. The counts
below are HTTPS CONNECT attempts, including retries. No requests reached
providers through the proxy. This run cannot measure successful validations
or predict request counts with normal connectivity.

| Repository | Kingfisher attempts | TruffleHog attempts |
|---|---:|---:|
| croc | 0 | 241 |
| rails | 0 | 18 |
| ruby | 0 | 252 |
| gitlab | 1 | 13,612 |
| django | 0 | 13 |
| lucene | 0 | 72 |
| mongodb | 0 | 3,533 |
| linux | 0 | 93 |
| typescript | 0 | 13 |
| **Total** | **1** | **17,847** |

## Benchmark Environment

Both timing sessions used an Apple M4 Max (arm64), 16 logical CPUs and 48 GiB
RAM. The November session used macOS 27.2 and the December session used 27.2.1.
The [methodology](benchmark/README.md#published-results) covers the measurement
order, input checks and differences between runs.

## Binary Size Comparison

On Linux, Kingfisher 2.26.0 is **73% smaller on x64** and **74% smaller on arm64**
than the UPX-packed executables shipped by TruffleHog 3.100.2. Across all six
platforms, Kingfisher is **49–61% smaller than Gitleaks 8.30.1** and
**47–54% smaller than Kingfisher 2.24.0**.

![Executable sizes for Kingfisher, Gitleaks and TruffleHog on Linux, macOS and Windows, including both packed and unpacked TruffleHog on Linux](./binary-size-comparison.png)

The table shows executable sizes after archive extraction, in decimal MB
(1 MB = 1,000,000 bytes). The final column shows the size after unpacking UPX.

| Platform | Kingfisher 2.26.0 | Gitleaks 8.30.1 | TruffleHog 3.100.2 | TruffleHog after `upx -d` |
|---|---:|---:|---:|---:|
| Linux x64 | **10.2 MB** | 22.0 MB | 38.1 MB (UPX) | 129.3 MB |
| Linux arm64 | **8.3 MB** | 20.8 MB | 32.2 MB (UPX) | 119.3 MB |
| macOS x64 | **10.0 MB** | 22.4 MB | 189.3 MB | — |
| macOS arm64 | **8.2 MB** | 21.3 MB | 178.9 MB | — |
| Windows x64 | **11.6 MB** | 22.6 MB | 185.2 MB | — |
| Windows arm64 | **9.9 MB** | 21.1 MB | 171.9 MB | — |

[TruffleHog’s release configuration](https://github.com/trufflesecurity/trufflehog/blob/v3.100.2/.goreleaser.yml)
applies UPX only on Linux. The macOS and Windows sizes include the debug symbols
that TruffleHog ships.

We built Kingfisher locally, including both Windows targets on Windows 11 ARM64.
We measured the official
[Gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) and
[TruffleHog](https://github.com/trufflesecurity/trufflehog/releases/tag/v3.100.2)
archives. See the [raw byte counts and measurement method](benchmark/README.md#binary-size-measurements).

### Why Kingfisher Does Not Use UPX

Kingfisher uses [compiler and linker optimizations](PERFORMANCE.md#7-memory-and-binary-size)
to keep the executable small. The operating system can load it directly
without unpacking it at startup.
File sizes alone do not measure runtime memory use.

## Capabilities

All three tools detect secrets. Kingfisher also includes separate, explicit
credential revocation for supported providers.

| Built-in capability | Kingfisher | TruffleHog OSS | Gitleaks |
|---|---|---|---|
| Secret discovery | ✅ | ✅ | ✅ |
| Live credential verification | ✅ | ✅ | ❌ |
| Credential revocation | ✅ | ❌ | ❌ |
| License | Apache-2.0 | AGPL-3.0 | MIT |

✅ Built in · ❌ Not supported as a built-in capability.

Capability sources are the versioned documentation for
[TruffleHog OSS 3.100.0](https://github.com/trufflesecurity/trufflehog/blob/v3.100.0/README.md)
and [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/blob/v8.30.1/README.md).

Kingfisher also extracts PDF page text in CLI file, Git-history, and archive scans. See
[coverage and limits](ADVANCED.md#pdf-text-extraction).

<!-- docs-site:exclude -->

## Kingfisher vs. NoseyParker

Kingfisher 2.26.0 had a lower median on **all nine repositories** and took
**72.6% less time** across the summed medians. Both series use five trials per
repository. The December 31 Kingfisher scans included archive extraction and
Base64 decoding. The separate November 20 NoseyParker scans used a fresh datastore
per trial and omitted those steps. See [inputs and commands](benchmark/README.md#published-results).

| Repository | Kingfisher 2.26.0 (s) | NoseyParker 0.24.0 (s) |
|---|---:|---:|
| croc | <1 | <1 |
| rails | 2 | 6 |
| ruby | 7 | 15 |
| gitlab | 45 | 168 |
| django | 1 | 5 |
| lucene | 4 | 11 |
| mongodb | 8 | 21 |
| linux | 42 | 170 |
| typescript | 14 | 49 |
| **Sum of medians** | **122 (2m 2s)** | 445 (7m 25s) |

![Median detection times for Kingfisher 2.26.0 and NoseyParker 0.24.0 on nine Git histories](./kingfisher-noseyparker-runtime.png)

<!-- /docs-site:exclude -->
