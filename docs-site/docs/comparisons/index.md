---
title: "Choose a secret scanner"
description: "Compare Kingfisher, Gitleaks, and TruffleHog OSS on scan speed, detection rules, live validation, credential response, and SDKs."
---

# Choose a secret scanner

Kingfisher 2.26.0 used **93.2% less scan time than Gitleaks** and **94.0% less than
TruffleHog OSS** in the [nine-repository detection benchmark](../reference/comparison.md#runtime-comparison-seconds).

| Built-in capability | Kingfisher | Gitleaks | TruffleHog OSS |
| --- | :---: | :---: | :---: |
| Secret detection | ✅ | ✅ | ✅ |
| Live credential validation | ✅ | ❌ | ✅ |
| Browser-based triage | ✅ | ❌ | ❌ |
| Credential revocation | ✅ | ❌ | ❌ |

## Where Kingfisher adds capability

- Compare rule counts, scan sources, and live checks. [Kingfisher vs Gitleaks](kingfisher-vs-gitleaks.md)
- Compare access mapping, report formats, and native SDKs. [Kingfisher vs TruffleHog OSS](kingfisher-vs-trufflehog.md)
- Follow a finding from detection to response. [Worked investigation](../blog/posts/2026-11-23-investigate-a-leaked-credential.md)

## Detection benchmark across nine repositories

![Detection-only runtime chart with Kingfisher finishing first on all nine repositories](../assets/images/runtime-comparison.png)

Each bar shows the median of five trials. The medians sum to **122 seconds (2m 2s)**
for Kingfisher 2.26.0, **1,799 seconds (29m 59s)** for Gitleaks 8.30.1 and
**2,042 seconds (34m 2s)** for TruffleHog OSS 3.100.0.
Kingfisher ran on December 31, 2026. The November 20
comparison runs used the same Git revisions. Live checks were disabled. Rules,
filters, Git enumeration, and archive handling can change the work each scanner
performs. [Per-repository timings and test setup](../reference/comparison.md#runtime-comparison-seconds)

## Does Kingfisher validate live credentials

Yes. The CLI validates detected credentials by default when the selected rule supports
it. Validation makes requests to provider services. Use `--no-validate` for detection
without those checks. An unavailable or inconclusive check is not proof that a credential
is inactive. See [validation outcomes](../usage/basic-scanning.md#finding-validation-statuses).

For a first scan of local files without live credential checks, run the
following after [installing Kingfisher](../getting-started/installation.md).

```sh
kingfisher scan /path/to/code --no-validate --view-report
```

Replace `/path/to/code` with your source directory. Detection-only scans return exit
code `200` when they report visible findings and `0` when they report none. Other outcomes
have their own exit codes. See [exit codes](../usage/advanced.md#exit-codes) before wiring
a scan into CI.

## Can Kingfisher show what a leaked credential can access

For supported credential types, access mapping collects identity, permission, and
resource evidence. Run it when you are authorized to inspect the account. Coverage
depends on the provider, credential permissions, and API responses. A resource missing
from a report does not prove that the credential cannot reach it.

See [access mapping and its limits](../features/blast-radius.md) and inspect the
[synthetic investigation walkthrough](../features/report-viewer.md#synthetic-investigation-walkthrough)
without connecting to a real account.

## Can Kingfisher revoke a leaked credential

For supported providers, yes. Revocation is a separate, explicit command or SDK call.
Scanning and validation do not revoke credentials. Some providers require supporting
values or a separate administrative credential. Others require rotation or revocation
through the provider directly.

See [revocation coverage and requirements](../features/revocation.md) before planning
containment. Removing a token from a file does not invalidate copies of it.

## Can I embed secret scanning in my application

Yes. The Rust, Python, and Node.js SDKs use the same native scanning engine in process.
SDK detection runs offline. Validation and revocation are separate operations that the
application must request explicitly.

| Application | Package and guide |
| --- | --- |
| Rust | [`kingfisher-scanner`](../reference/library.md) |
| Python | [`kingfisher-secret-scanner` with `kingfisher_sdk`](../reference/python-bindings.md) |
| JavaScript or TypeScript on Node.js | [`kingfisher-secret-scanner`](../reference/javascript-bindings.md) |

See how a Node.js app combines Git history scanning, a redacted report, and
optional validation. [Kingfisher Workbench walkthrough](../blog/posts/2026-11-19-secret-scanning-in-nodejs.md)

The CLI distribution on PyPI is `kingfisher-bin`. The Python SDK distribution is
`kingfisher-secret-scanner`. Choose the SDK when you need findings inside your process
and the CLI when you need a command for a terminal or job runner.

## Where can I check the evidence

The [project background](../reference/project.md#production-use-and-integrations) links
to public production and integration references. The [benchmark guide](../reference/comparison.md)
records tool versions, scan settings, measurements, and methodology. The
[rules browser](../rules/builtin-rules.md) lists detection, validation, blast-radius
analysis, and direct revocation capabilities by rule. Use those references to check
that a feature covers your actual workload.
