---
date: 2026-04-28
title: "Scanning an Entire GitHub Organization for Leaked Secrets"
description: >
  Step-by-step guide to scanning every repository in a GitHub organization
  for leaked credentials with Kingfisher — including history, issues, wikis,
  and gists — and validating which secrets are still live.
categories:
  - Tutorials
tags:
  - github
  - secret-scanning
  - validation
  - tutorial
---

# Scanning an Entire GitHub Organization for Leaked Secrets

Most organizations have more GitHub surface area than they think: active
services, abandoned repositories, internal tooling, forks, experiments, and
projects inherited through acquisitions. A credential leaked in a five-year-old
archived repo can still be live today.

Kingfisher can enumerate every repository in a GitHub organization, scan the
full git history, and then **validate which credentials are still live** so
you can focus on what needs rotation first.

<!-- more -->

## What you need

- Kingfisher installed (`brew install kingfisher`, or grab a
  release from [GitHub](https://github.com/mongodb/kingfisher/releases)).
- Read access to the repositories in scope. Supply a token through
  `KF_GITHUB_TOKEN` or use a [GitHub App](../../usage/integrations.md#scan-a-github-organization).
- Space for clones. Use `--git-clone-dir` before `github` to choose the volume.
- Permission to validate supported credentials. Add `--no-validate` for detection only.

## The one-liner

```bash
kingfisher scan github --organization my-org --repo-type all --redact
```

The default `source` repository type excludes forks. `--repo-type all`
includes forks visible to your account. The CLI scans the fetched Git history
and validates supported findings. Add `--list-only` to review the target list first.

## Tuning for real-world orgs

Real organizations have huge monorepos, archived junk, mirrored forks, and
repositories you already know are out of scope. Three flags handle most of
the tuning:

```bash
kingfisher scan --git-clone-dir ./kf-clones github --organization my-org \
  --repo-clone-limit 500 \
  --github-exclude 'my-org/*-archive' \
  --github-exclude 'my-org/legacy-monorepo' \
  --redact \
  --format sarif \
  --output kf-findings.sarif
```

- **`--repo-clone-limit`** caps the number of clones per scan. It is useful
  for staged rollouts or staying under a disk budget.
- **`--github-exclude`** accepts exact `OWNER/REPO` strings or gitignore-style
  globs (`my-org/*-archive`). Repeat the flag for each pattern. Matching is
  case-insensitive.
- **`--git-clone-dir`** moves clones off your home volume. Combine with
  `--keep-clones` if you want to re-scan later without re-cloning.

## Pulling in issues, wikis, and gists

Secrets don't only live in code. Issues and pull request descriptions are a
common leak source: someone pastes a stack trace with a JWT, or an
"on-call handoff" issue with a temporary token that never gets rotated. Add
`--repo-artifacts` to fetch these:

```bash
kingfisher scan --repo-artifacts github --organization my-org --redact
```

This pulls each repo's issues, pull requests, wiki, and any **public** gists
owned by the repo owner, then scans that material as well. It does consume API
calls, so budget for that if the org is large or your token is already near a
rate limit.

## Reading the output

The default `pretty` output is fine for interactive terminal use. For
automation, pick a format that matches your downstream consumer:

```bash
# JSON for custom tooling
kingfisher scan github --organization my-org --redact --format json --output findings.json

# SARIF for GitHub code scanning, GitLab, or any SARIF-aware UI
kingfisher scan github --organization my-org --redact --format sarif --output findings.sarif

# Optional TOON for token-efficient LLM or agent input
kingfisher scan github --organization my-org --redact --format toon
```

The interactive HTML report is often the fastest way to triage a large scan.
You can filter by rule, validation status, or repository, then click through
to the exact commit and line:

```bash
kingfisher scan github --organization my-org --redact --format html --output kf-report.html
```

## Triage by validation status

Review active findings first. An inconclusive check can still represent a
live credential. This query prints the rule and location of verified-active findings.

```bash
jq '.findings[] | select(.finding.validation.outcome == "verified_active")
    | {rule: .rule.id, path: .finding.path, line: .finding.line}' findings.json
```

If authorized, add `--blast-radius` to the JSON scan to collect access evidence.
Open the report with `kingfisher view findings.json` and review the [defender
workflow](../../usage/defender-workflow.md) before revoking or rotating a credential.

## Wiring it into a recurring job

The following GitHub Actions job checks current snapshots each night.
Store the read token as `KF_GITHUB_TOKEN` and set the `KINGFISHER_IMAGE`
repository variable to a digest-pinned Kingfisher image reference (for example
`ghcr.io/mongodb/kingfisher:2.23.0@sha256:2e8dd1e9e27f533401824f73626ffb142f405c38cd3977e068dfd48272c4f61d`).
Use a restricted repository because the report includes internal paths and
repository names.

```yaml
name: nightly-org-secret-scan

on:
  schedule:
    - cron: "17 3 * * *"
  workflow_dispatch:

concurrency:
  group: kingfisher-nightly
  cancel-in-progress: false

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 360
    permissions: {}
    steps:
      - name: Prepare output directory
        run: mkdir -p reports

      - name: Scan the GitHub organization
        env:
          KF_GITHUB_TOKEN: ${{ secrets.KF_GITHUB_TOKEN }}
          KINGFISHER_IMAGE: ${{ vars.KINGFISHER_IMAGE }}
        run: |
          if [[ ! "$KINGFISHER_IMAGE" =~ ^ghcr\.io/mongodb/kingfisher:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$ ]]; then
            echo "Error: vars.KINGFISHER_IMAGE must be a digest-pinned ghcr.io/mongodb/kingfisher:<version>@sha256:<64-hex> reference." >&2
            exit 1
          fi
          docker run --rm \
            -e KF_GITHUB_TOKEN \
            -v "$PWD/reports:/reports" \
            "$KINGFISHER_IMAGE" \
            scan --git-history none github --organization my-org --repo-type all \
              --redact --format json --output /reports/findings.json

      - name: Upload scan report
        if: always()
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: kingfisher-findings-${{ github.run_id }}
          path: reports/findings.json
```

The scan step fails on nonzero exits, including `200` for findings and `205`
for verified-active findings. `if: always()` lets the upload step run in either
case. Also inspect the [audit summary](../../features/repository-audit.md)
for repositories the scanner could not fetch or fully scan.

### A weekly deep scan

For a full-history pass, use a second workflow with a weekly schedule and a
different concurrency group. Replace the Docker command in the scan step with
the following command. Git-specific options go **before** `github`.

```bash
docker run --rm -e KF_GITHUB_TOKEN -v "$PWD/reports:/reports" \
  "$KINGFISHER_IMAGE" \
  scan --git-history full --repo-artifacts github --organization my-org --repo-type all \
    --redact --format json --output /reports/findings.json
```

Review available disk and API quotas before scheduling this job. Use the
same scope for both scans when [comparing reports](../../usage/basic-scanning.md#compare-reports).
