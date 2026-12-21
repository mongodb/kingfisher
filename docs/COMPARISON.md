# Kingfisher Capabilities and Open-Source Comparisons

[← Back to README](../README.md)

For a decision guide, read [Kingfisher vs Gitleaks](../docs-site/docs/comparisons/kingfisher-vs-gitleaks.md)
or [Kingfisher vs TruffleHog](../docs-site/docs/comparisons/kingfisher-vs-trufflehog.md).
The [scanner selection guide](../docs-site/docs/comparisons/index.md) covers validation,
access mapping, revocation, and application embedding.

## Runtime Comparison (seconds)

Scanned November 20, 2026 using Kingfisher 2.20, TruffleHog 3.100.0, and
Gitleaks 8.30.1. Each value is the median wall-clock time of five sequential
trials over the local repositories and their available Git history. Kingfisher
and TruffleHog ran with live credential checks disabled.
Gitleaks only detects secrets. Update checks were disabled where available.
TruffleHog scanned the local clones in place. Kingfisher used its default
detection settings, including archive extraction. Tool-specific filters and Git
enumeration affect coverage. [Benchmark commands and methodology](benchmark/README.md).

| Repository | Kingfisher | TruffleHog | Gitleaks |
|---|---:|---:|---:|
| croc | 0.36 | 2.54 | 2.35 |
| rails | 4.93 | 21.42 | 25.26 |
| ruby | 17.83 | 102.05 | 46.92 |
| gitlab | 83.96 | 462.59 | 726.61 |
| django | 3.96 | 372.25 | 19.60 |
| lucene | 11.12 | 87.03 | 50.22 |
| mongodb | 17.45 | 223.09 | 161.34 |
| linux | 86.92 | 626.05 | 588.86 |
| typescript | 20.07 | 145.31 | 177.60 |
| **Sum of medians** | **246.62** | 2,042.32 | 1,798.76 |

Totals use unrounded medians. Kingfisher had the lowest median on **all nine
repositories**. Across the summed per-repository medians, it used **86% less time than Gitleaks** and **88% less time
than TruffleHog OSS**. These figures measure detection-only runtime for this workload.

A replacement trial after disk space was restored supplies the fifth usable
GitLab TruffleHog measurement.

TruffleHog logged localized errors while parsing Git dates and reading compressed
streams. The Linux checkout had pre-existing changes, and scanners handle working
trees and Git history differently.

![Median detection-only runtime by repository](./runtime-comparison.png)

<!-- docs-site:exclude -->
[Original chart backup](runtime-comparison-original.png)
<!-- /docs-site:exclude -->

### Validated/Verified Findings Comparison

These counts come from a separate run with live credential checks. Gitleaks has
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

Apple M4 Max, macOS 27.2 (arm64), 16 logical CPUs, 48 GiB RAM.

## Binary Size Comparison

Binary sizes below compare **uncompressed native executables** (`1 MB = 10⁶ B`) for
Kingfisher 2.24.0 (Rust 1.99, stripped, no UPX),
[TruffleHog v3.100.2](https://github.com/trufflesecurity/trufflehog/releases/tag/v3.100.2),
and [Gitleaks v8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1), alongside
each project's shipped packed/archive sizes. Lower is better.

![Uncompressed executable binary size comparison for Kingfisher 2.24.0, TruffleHog v3.100.2, and Gitleaks v8.30.1 across Linux, macOS, and Windows](./binary-size-comparison.png)

| Platform | Kingfisher 2.24.0 (uncompressed / archive) | TruffleHog v3.100.2 (uncompressed / shipped) | Gitleaks v8.30.1\* (uncompressed / archive) |
|---|---:|---:|---:|
| Linux x64 (`amd64`) | **21.99 MB** / 10.88 MB `.tgz` | 129.28 MB† / 38.07 MB UPX (36.87 MB `.tar.gz`) | 21.96 MB / 8.23 MB `.tar.gz` |
| Linux `arm64` | **17.96 MB** / 10.27 MB `.tgz` | 119.28 MB† / 32.23 MB UPX (30.99 MB `.tar.gz`) | 20.78 MB / 7.60 MB `.tar.gz` |
| macOS `arm64` | **15.82 MB** / 9.02 MB `.tgz` | 178.90 MB‡ / 77.10 MB `.tar.gz` | 21.32 MB / 7.90 MB `.tar.gz` |
| macOS x64 (`amd64`) | **19.68 MB** / 9.89 MB `.tgz` | 189.31 MB‡ / 81.41 MB `.tar.gz` | 22.40 MB / 8.36 MB `.tar.gz` |
| Windows x64 (`amd64`) | **22.88 MB** / 10.92 MB `.zip` | 185.24 MB‡ / 78.82 MB `.tar.gz` | 22.58 MB / 8.44 MB `.zip` |
| Windows `arm64` | **18.74 MB** / 9.55 MB `.zip` | 171.91 MB‡ / 72.12 MB `.tar.gz` | 21.11 MB / 7.70 MB `.zip` |

Across all six platforms, Kingfisher 2.24.0's uncompressed executable is **83–91% smaller
than uncompressed TruffleHog v3.100.2**—and on Linux, Kingfisher's un-packed binary is still
**42–44% smaller than TruffleHog's UPX-packed binary** (`21.99 MB` vs. `38.07 MB` on x64;
`17.96 MB` vs. `32.23 MB` on `arm64`). Kingfisher's release archives (`9.02–10.92 MB`) are
**67–88% smaller** than TruffleHog's (`30.99–81.41 MB`).

Against Gitleaks v8.30.1, Kingfisher is **smaller on four of six platforms** (`11–26%`
smaller on Linux `arm64`, macOS `arm64`, macOS x64, and Windows `arm64`) and within
`0.03–0.30 MB` on Linux x64 and Windows x64, despite shipping substantially broader
capabilities.

\* **Feature scope:** Gitleaks v8.30.1 is a detection-only CLI with 222 rules. It does not
bundle live credential validation, blast-radius access mapping, credential revocation, a
browser report viewer, or document/archive extractors (PDF, Office, SQLite, archives).
Kingfisher 2.24.0 ships 603 built-in rules alongside all of those capabilities.

† **TruffleHog Linux UPX packing:** TruffleHog's
[`.goreleaser.yml`](https://github.com/trufflesecurity/trufflehog/blob/v3.100.2/.goreleaser.yml)
runs `upx -q` only on Linux releases. Uncompressed Linux sizes were measured by decompressing
the official v3.100.2 binaries with `upx -d`.

‡ **TruffleHog macOS and Windows debug symbols:** In v3.100.2, TruffleHog passes Go's
`-s -w` strip flags only on Linux. Its macOS and Windows binaries include roughly 50–55 MB
of DWARF debug and symbol data; even excluding those sections, the stripped macOS and
Windows code/data footprint remains roughly 119–135 MB (~5.5–7.5× Kingfisher).

### Why Kingfisher Does Not Use UPX

Comparing uncompressed executables reflects actual runtime footprint and avoids masking
binary bloat behind executable packers. Shipping UPX-packed release binaries introduces
well-known operational and security trade-offs:

- **Runtime decompression and private memory:** UPX unpacks the executable into private
  anonymous memory at every startup (commonly via `memfd_create` or anonymous executable
  mappings on Linux). That adds launch latency and prevents the OS kernel from demand-paging
  and sharing read-only code pages across concurrent processes or containers—so a 38 MB
  UPX-packed Linux binary expands back to ~129 MB of private memory per process.
- **EDR and antivirus false positives:** Because UPX is frequently used to pack malware,
  UPX-compressed CLI tools trigger elevated heuristic alerts, quarantine events, and
  allowlisting friction in enterprise security products.
- **Hardened Linux compatibility:** Decompressing into anonymous executable memory conflicts
  with W^X enforcement, SELinux `deny_execmem`, strict seccomp profiles, and `noexec` mounts.
- **Inspection and code-signing limits:** UPX strips standard ELF section headers, interfering
  with static inspection, SBOM/build-info extraction, and crash symbolization, and breaks
  standard macOS notarization and Windows Authenticode signing workflows (which is why
  TruffleHog packs only Linux builds).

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

| Repository | Kingfisher 2.20\* (s) | NoseyParker 0.24.0 (s) |
|---|---:|---:|
| croc | 0.36 | 0.52 |
| rails | 4.93 | 6.13 |
| ruby | 17.83 | 14.56 |
| gitlab | 83.96 | 167.78 |
| django | 3.96 | 5.27 |
| lucene | 11.12 | 10.65 |
| mongodb | 17.45 | 21.34 |
| linux | 86.92 | 169.94 |
| typescript | 20.07 | 48.69 |
| **Sum of medians** | **246.62** | 444.87 |

![November 2026 median runtimes for Kingfisher 2.20 and NoseyParker 0.24.0 across nine repositories](./kingfisher-noseyparker-runtime.png)

\* Kingfisher extracted and scanned archive contents and decoded embedded Base64.
NoseyParker ran without those preprocessing steps.

Kingfisher was **faster** on seven of nine repositories and took 44.6% less time
across the sum of the medians.

<!-- /docs-site:exclude -->
