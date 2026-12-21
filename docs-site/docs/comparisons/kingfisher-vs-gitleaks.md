---
title: "Kingfisher vs Gitleaks"
description: "Explore Kingfisher's 603 built-in rules and compare published scan runtimes, credential validation, access mapping, revocation, visual triage, and native SDKs with Gitleaks."
---

# Kingfisher vs Gitleaks

Kingfisher's [current catalog](../rules/builtin-rules.md) contains **603 built-in rules**
(533 visible detectors and 70 hidden helpers), compared with **222 rules in Gitleaks v8.30.1**.
In the [nine-repository detection benchmark](../reference/comparison.md#runtime-comparison-seconds),
Kingfisher v2.20.0 used **86% less scan time** than Gitleaks v8.30.1.

| Built-in capability | Kingfisher | Gitleaks |
| --- | :---: | :---: |
| Secret detection | ✅ | ✅ |
| Live credential validation | ✅ | ❌ |
| Browser-based triage | ✅ | ❌ |
| Credential revocation | ✅ | ❌ |

## Scan time on nine repositories

![Paired bars for Kingfisher and Gitleaks on all nine benchmark repositories, with median scan times and percentage savings for Kingfisher](../assets/images/runtime-kingfisher-vs-gitleaks.png)

Both tools use the same seconds scale. The time columns show the median of
five trials with live checks disabled. The medians sum to **246.62 seconds
for Kingfisher** and **1,798.76 seconds for Gitleaks**. Rules, Git enumeration,
archives, and exclusions affect the work performed.
[Full timings and methodology](../reference/comparison.md#runtime-comparison-seconds)

Despite bundling 603 rules, live validation, blast-radius mapping, revocation, and
document extractors, Kingfisher 2.24.0 binaries (`15.8–22.9 MB`) are also **smaller
than Gitleaks v8.30.1 on four of six platforms** (`20.8–22.6 MB`) and virtually tied
on Linux x64 and Windows x64.
[Binary size comparison](../reference/comparison.md#binary-size-comparison)

## Rule coverage

The [current Kingfisher catalog](../rules/builtin-rules.md) includes **78 bundled first-party
AI and developer-infrastructure provider rules**. The default confidence threshold selects
601 of the 603 built-ins. Across the full catalog, 360 rules include validation, 157 support
blast-radius analysis (131 Betterleaks v2 analyzers and 57 native access-map handlers), and
55 support direct revocation.

For the versions benchmarked, the [Kingfisher v2.20.0 catalog](https://github.com/mongodb/kingfisher/tree/v2.20.0/crates/kingfisher-rules/generated/rules)
contained 503 rules (456 visible detectors and 47 helpers; 502 selected at default confidence).
The [Gitleaks v8.30.1 default TOML](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml)
contained 222 rules. These counts describe catalog entries, not distinct providers or accuracy.

## Scan beyond the repository

Scan Git history, GitHub organizations, GitLab groups, S3, GCS, Azure Blob,
Docker images, and supported collaboration platforms. Extract content from
archives, office documents, SQLite, Python bytecode, and PDF page text.
[Source integrations](../usage/integrations.md) and [extraction limits](../usage/advanced.md#pdf-text-extraction)

Reviewing a repository in scope for a bounty? Start with a detection-only scan
and open the results in your browser.

```sh
kingfisher scan . --no-validate --view-report
```

## Build your own secret scanner

Embed the native engine, then decide what to scan, which rules to use, and
where findings go. Load the rules once and reuse the scanner as content arrives.

| Application | SDK and example use |
| --- | --- |
| Python | [Native Python SDK](../reference/python-bindings.md) for a worker that scans uploads or prompts |
| JavaScript or TypeScript on Node.js | [Node.js SDK](../reference/javascript-bindings.md) for a service or VS Code extension |
| Rust | [Scanner crate](../reference/library.md) for a scanning service or pipeline |

See [Kingfisher Workbench](../blog/posts/2026-11-19-secret-scanning-in-nodejs.md),
a complete Node.js app with Git-history scanning, progress, and redacted HTML
reports. SDK detection is offline. Validation and revocation are explicit,
separate operations.

## Catch leaks before a commit

Pick an installer that fits your setup.

- Homebrew with `brew install kingfisher`
- mise with `mise use --global github:mongodb/kingfisher`
- uv with `uv tool install kingfisher-bin`

Then add a [Git hook](../getting-started/installation.md#pre-commit-hooks),
use the [pre-commit framework](../getting-started/installation.md#using-the-pre-commit-framework),
or integrate with [Husky](../getting-started/installation.md#using-husky-nodejs-projects).
To check staged changes locally before wiring up the hook, run this from the
repository root.

```sh
kingfisher scan . --staged --no-validate
```

[All installation options](../getting-started/installation.md)

## Take a finding through response

**Follow the [Defender Workflow](../usage/defender-workflow.md) from detection to containment.**

For an actionable handoff, include the masked finding, repository path,
commit, exact rule ID, and scan scope. Share redacted evidence and use
placeholders in the reproduction steps.

When the program authorizes live checks, use validation to establish whether
a supported credential is active. A blast-radius map can show which identity
the credential belongs to and what it could affect. Distinguish observed
access from potential or conditional permissions and record where the evidence
ends. [Blast-radius mapping](../features/blast-radius.md)

The viewer can copy existing validation and revocation commands from compatible
private reports. Redacted reports omit those secret-bearing commands. Use
placeholder steps in shared reports.

Give the authorized triager a validation step with the finding's rule ID.

```sh
kingfisher validate --rule RULE_ID -
```

For a supported rule, give the authorized owner a separate containment step.

```sh
kingfisher revoke --rule RULE_ID -
```

Replace `RULE_ID` with the exact reported ID. The recipient supplies the
original credential privately through standard input. Some providers require
supporting values through `--var NAME=value` or a separate management credential.
Follow the [provider requirements](../features/revocation.md#provider-coverage-and-limits).
Revocation is explicit and can affect workloads. Scans never revoke.

Configure CI or scheduled scans to send alerts automatically when each scan
finishes. Route them to Slack, Discord, Microsoft Teams, Mattermost, Google
Chat, or a JSON webhook. Page on active credentials or successful access maps
and keep inconclusive findings in the protected report. [Alert filters and setup](../usage/alerts.md)

![Kingfisher investigation view with synthetic AWS permissions and a conditional role path](../assets/screenshots/blast-radius-investigation.jpg)

The screenshot uses synthetic AWS data and shows recorded permission evidence,
including a conditional role path. The [report viewer](../features/report-viewer.md)
also imports Gitleaks JSON, so you can investigate existing reports.

## Check the fit

Reviewed on November 23, 2026 against Kingfisher 2.20.0 and Gitleaks v8.30.1.
Gitleaks remains a focused detector with TOML rules, allowlists, baselines, and
[pre-commit integration](https://github.com/gitleaks/gitleaks/blob/v8.30.1/README.md#pre-commit).
Kingfisher adds the response workflow and native SDKs described here.
Compare findings on your own corpus and inspect the [rule capabilities](../rules/builtin-rules.md).
Kingfisher uses Apache-2.0 and Gitleaks uses [MIT](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE).
