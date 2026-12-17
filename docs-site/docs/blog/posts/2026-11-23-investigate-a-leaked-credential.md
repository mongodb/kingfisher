---
date: 2026-11-23
slug: investigate-a-leaked-credential
title: "Investigate a leaked credential with Kingfisher"
description: >
  Practice secret detection and report triage with synthetic data, then follow
  a deliberate workflow for live validation, access mapping, and revocation.
categories:
  - Tutorials
tags:
  - secret-scanning
  - validation
  - blast-radius
  - revocation
---

# Investigate a leaked credential with Kingfisher

A leaked credential raises several questions. Where did it appear? Does it
still authenticate? What could someone access with it? Which workload needs a
replacement before the old credential can be disabled?

Kingfisher connects detection, validation, access mapping, and report triage.
Revocation remains a separate action that you choose explicitly. This tutorial
starts with a synthetic token and a detection-only scan, then shows how the same
workflow applies to a credential you are authorized to investigate.

<!-- more -->

## 1. Create a practice file

Install the CLI using the [installation guide](../../getting-started/installation.md).
The fixture steps also use Python 3, invoked below as `python`.

Work in an empty directory. Save and run this Python snippet to create a small
configuration file with a synthetic GitHub personal access token.

```python
from pathlib import Path

practice = Path("kingfisher-practice")
practice.mkdir(exist_ok=True)
(practice / "service.env").write_text(
    "GITHUB_TOKEN=ghp_p7R3k9Mx2N5q8W4b6C1d0F9h3J7s5V2x8L4z\n",
    encoding="utf-8",
)
```

This value is a detection fixture, not an issued credential. Keep validation
disabled throughout the practice scan.

## 2. Detect the token without contacting GitHub

Run this command from the directory containing `kingfisher-practice`.

```bash
kingfisher scan ./kingfisher-practice \
    --no-validate --no-update-check \
    --format json \
    --output practice-findings.json
```

`--no-validate` disables credential checks. `--no-update-check` also disables
the CLI's release check. Saving the report outside the scanned directory
keeps it out of later scans.

Expect one visible finding and exit code `200`. If your shell or CI job stops
on nonzero exit codes, handle this expected result before continuing.

Read a few fields from the report without printing the token.

```python
import json
from pathlib import Path

report = json.loads(Path("practice-findings.json").read_text(encoding="utf-8"))
for item in report["findings"]:
    finding = item["finding"]
    print(item["rule"]["name"], finding["line"], finding["validation"]["outcome"])
```

The expected output is `github-pat 1 not_attempted`.
Detection establishes that the value matches a credential format. It does
not establish that the value works.

## 3. Review the finding in the browser

Open the report with the local viewer.

```bash
kingfisher view practice-findings.json
```

Find `service.env`, inspect the rule and line number, and confirm that
validation is marked as not attempted. The practice report has no access-map
evidence because no provider requests were made.

For a richer triage exercise, download the
[synthetic investigation report](../../viewer/investigation-demo.json) and
load it in the [hosted viewer](../../viewer/index.html). Its recorded identities,
permissions, and resources let you practice following a finding into its
access map. Those records are illustrative data, not results from a live
account investigation.

The viewer renders imported reports in your browser. Redacted reports still
contain paths and other investigation metadata, so review them before sharing.
Redaction also omits generated validation, access-map, and revocation commands
that would otherwise contain the credential.

## 4. Remove the practice leak and scan again

Replace the synthetic value with an empty setting.

```python
from pathlib import Path

Path("kingfisher-practice/service.env").write_text(
    "GITHUB_TOKEN=\n",
    encoding="utf-8",
)
```

Run the same scan with a new report path.

```bash
kingfisher scan ./kingfisher-practice \
    --no-validate --no-update-check \
    --format json \
    --output practice-clean.json
```

The cleaned fixture produces no findings and exit code `0`. This confirms
that the scanner no longer finds the value in the current file.
It says nothing about Git history or copies elsewhere.

The practice exercise is complete. The remaining steps apply to real incidents
and make authenticated requests. Use a credential and account you are authorized
to investigate, not the synthetic fixture.

## 5. Validate a real finding

A normal CLI scan validates supported findings by default. To scan a local
repository and its available Git history, run the following command after
replacing `./affected-repository` with your repository path.

```bash
kingfisher scan ./affected-repository \
    --format json \
    --output validated-findings.json
```

Keep the full report private while investigating. It can contain credentials
and provider responses. Use a redacted report for sharing. An active-only
filter can hide inconclusive findings that still need attention.

| Outcome | How to interpret it |
| --- | --- |
| `verified_active` | A validator accepted the credential |
| `verified_inactive` | A live validator authoritatively rejected it |
| `unavailable` | A provider or network condition prevented a conclusion |
| `not_attempted` | No validation result was produced |

Other outcomes include skipped checks and locally derived cryptographic
results. See [validation statuses](../../usage/basic-scanning.md#finding-validation-statuses)
for their meanings. An unavailable check is not evidence that a credential
is inactive.

For a known classic GitHub personal access token, validate just that value
through standard input in a protected terminal.

```bash
kingfisher validate --rule github-pat -
```

Paste the credential and end input using your terminal's EOF sequence. Standard
input keeps the value out of the command arguments and shell history. It does
not hide text displayed by your terminal.

Scan exit code `205` indicates a visible validated finding. Exit codes `200`
and `0` describe findings, not complete scan coverage. Inspect the report's
`audit` section for partial or failed scans before treating a result as complete.

## 6. Inspect access when you need more context

For supported credentials, access mapping collects provider-specific identity,
permission, and resource evidence. It makes additional authenticated requests.
For the same classic GitHub token, run this command and supply the value through
standard input.

```bash
kingfisher blast-radius --rule github-pat -
```

Use the evidence to identify the account owner and affected resources. Coverage
depends on the provider and the credential's permissions. A missing resource in
the report is not proof that the credential cannot reach it.
See [blast-radius mapping](../../features/blast-radius.md) for coverage and limits.

## 7. Replace and revoke the credential deliberately

Identify dependent workloads and arrange their replacement credential before
disabling the exposed one when the incident allows that sequence. For supported
classic GitHub tokens, this separate command requests revocation.

```bash
kingfisher revoke --rule github-pat -
```

Supply the exposed credential only after reviewing the provider action and
confirming that you intend to revoke it. Scanning, validation, and mapping do
not run this action automatically. If the credential type cannot be revoked
through Kingfisher, use the provider's own rotation or revocation process.
See [supported revocation](../../features/revocation.md).

GitHub's HTTP 202 means it accepted the report. Confirm that the old
credential is rejected before considering containment complete. Remove the
value from current source and review retained copies in history, artifacts,
logs, and forks. Revocation does not erase those copies.

Rescan the affected scope and preserve the report with its coverage evidence.
A revoked value may still be detected because detection and credential activity
are different facts. Follow the [defender workflow](../../usage/defender-workflow.md)
for notifications, repository coverage, and operational follow-through.
