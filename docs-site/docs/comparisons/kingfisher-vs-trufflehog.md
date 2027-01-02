---
title: "Kingfisher vs TruffleHog OSS"
description: "Kingfisher used 94.0% less detection time than TruffleHog OSS in the published benchmark. Compare access maps, visual triage, revocation, native SDKs, and licensing."
---

# Kingfisher vs TruffleHog OSS

Kingfisher 2.26.0 used **94.0% less scan time** than TruffleHog OSS 3.100.0 in the
[nine-repository detection benchmark](../reference/comparison.md#runtime-comparison-seconds).

| Built-in capability | Kingfisher | TruffleHog OSS |
| --- | :---: | :---: |
| Secret detection | ✅ | ✅ |
| Live credential validation | ✅ | ✅ |
| Browser-based triage | ✅ | ❌ |
| Credential revocation | ✅ | ❌ |

Feature comparison reviewed on November 23, 2026 against Kingfisher 2.20.0 and
[TruffleHog v3.100.0](https://github.com/trufflesecurity/trufflehog/blob/v3.100.0/README.md).
This page compares the open-source tools. TruffleHog Enterprise has a separate
product scope.

## Scan time on nine repositories

The nine per-repository medians sum to **122 seconds (2m 2s)** for Kingfisher
and **2,042 seconds (34m 2s)** for TruffleHog. TruffleHog took **16.7 times as long**.
Each row shows the median of five detection-only trials on the same machine and
Git revisions. Kingfisher ran on December 31, 2026 and TruffleHog on November 20.

![Paired bars for Kingfisher and TruffleHog OSS on all nine benchmark repositories, with median scan times and percentage savings for Kingfisher](../assets/images/runtime-kingfisher-vs-trufflehog.png)

[Full timings and methodology](../reference/comparison.md#runtime-comparison-seconds)

On Linux, Kingfisher 2.26.0 is **73% smaller on x64** and **74% smaller on arm64**
than TruffleHog 3.100.2’s UPX-packed binaries. On x64 the executables measure
10.2 MB and 38.1 MB respectively.
[Compare executable sizes on all six platforms](../reference/comparison.md#binary-size-comparison)

## Build your own scanner

Embed the native engine and build the scanner your team needs. Choose the
inputs, rules, and output, then reuse the scanner across requests.

- **Python** workers, upload handlers, and prompt checks use
  [`kingfisher-secret-scanner` and `kingfisher_sdk`](../reference/python-bindings.md).
- **JavaScript and TypeScript on Node.js** services, CLI tools, and VS Code
  extensions use the [`kingfisher-secret-scanner` npm SDK](../reference/javascript-bindings.md).
- **Rust** services and security tools use
  [`kingfisher-scanner`](../reference/library.md).

SDK detection runs offline. Request validation and revocation separately.
For a complete Node.js application with Git history scanning and redacted
reports, try [Kingfisher Workbench](../blog/posts/2026-11-19-secret-scanning-in-nodejs.md).

## Investigate access and contain the credential

Follow the [Defender Workflow](../usage/defender-workflow.md) from detection
through live validation, access mapping, triage, notifications, and containment.
Add `--blast-radius` to collect identity, permission, and resource evidence for
supported findings, then open the browser viewer to inspect it.

```bash
kingfisher scan ./authorized-repository --blast-radius --view-report
```

This makes authenticated provider requests. Use it only for accounts you are
authorized to inspect. [Mapping coverage](../features/blast-radius.md) depends
on the credential type, its permissions, and the provider responses.

![The Flow Map connects a synthetic AWS identity to four resources](../assets/screenshots/blast-radius-map.jpg)

To inspect the underlying permissions, [open the synthetic report](../viewer/investigation-demo.json),
select **Blast Radius → AWS** and expand **Authorization evidence & probes** in **Cards**.

## Hand off evidence the owner can act on

Authorized blast-radius evidence can demonstrate a finding's impact and scope.
Distinguish observed resources and confirmed permissions from potential access
paths. Record mapping limits so a partial view does not become a claim of full
access. Share a redacted report or screenshots with the masked finding, rule ID,
repository, file path, and commit when available.

Compatible private, unredacted reports let the viewer copy generated validation
and revocation commands. Redacted reports omit those secret-bearing commands.
Give the triager placeholder steps instead of raw credentials. Replace
`RULE_ID` with the finding's exact rule ID and supply the credential privately
through standard input in a protected terminal.

```sh
kingfisher validate --rule RULE_ID -
```

For [supported revocation rules](../features/revocation.md), an authorized owner
can take this separate, explicit action after reviewing dependent workloads.

```sh
kingfisher revoke --rule RULE_ID -
```

Supply required captured values and separate management credentials as the
provider guide requires, including `--var` inputs where applicable. Keep them
private and follow the
[provider requirements](../features/revocation.md#provider-coverage-and-limits).
Scanning and validation never revoke credentials automatically.

Configure CI or scheduled scans to notify Slack, Discord, Microsoft Teams,
Mattermost, Google Chat, or a JSON webhook automatically when a scan finishes.
Page on active credentials or findings with a successful access map. Put a
link to the protected report in each alert. [Alert filters and setup](../usage/alerts.md)

## Catch leaks before the commit

Use the [Git hook installer](../getting-started/installation.md#pre-commit-hooks),
the [pre-commit framework](../getting-started/installation.md#using-the-pre-commit-framework),
or [Husky for Node.js projects](../getting-started/installation.md#using-husky-nodejs-projects)
to check staged content before it enters history.

Pick an installer that fits your setup.

- Homebrew with `brew install kingfisher`
- mise with `mise use --global github:mongodb/kingfisher`
- uv with `uv tool install kingfisher-bin`

For bounty research, start with a detection-only Git history scan of a repository
in scope.

```sh
kingfisher scan . --no-validate --view-report
```

[All installation options](../getting-started/installation.md)

TruffleHog OSS also supports live verification, SARIF, and standalone `analyze`
for selected credentials. Its [pinned CLI reference](https://github.com/trufflesecurity/trufflehog/blob/v3.100.0/README.md#usage)
documents those capabilities. Kingfisher ships under Apache-2.0 and TruffleHog
under [AGPL-3.0](https://github.com/trufflesecurity/trufflehog/blob/v3.100.0/LICENSE).
