---
title: "Quick Start"
description: "Install Kingfisher and run your first scan. Scan files, Git repos, and cloud platforms for leaked secrets."
---

# Quick Start

Install Kingfisher, scan a target, and inspect the results.

## 1. Install Kingfisher

=== "Homebrew"

    ```bash
    brew install kingfisher
    ```

=== "PyPI"

    ```bash
    uv tool install kingfisher-bin
    ```

=== "Docker"

    ```bash
    docker run --rm -v "$PWD":/src:ro \
      ghcr.io/mongodb/kingfisher:2.23.0@sha256:2e8dd1e9e27f533401824f73626ffb142f405c38cd3977e068dfd48272c4f61d \
      scan /src --git-history none --no-validate --no-update-check --redact --format toon
    ```

=== "Script (Linux/macOS)"

    ```bash
    curl -fsSL \
        https://raw.githubusercontent.com/mongodb/kingfisher/v2.23.0/scripts/install-kingfisher.sh \
        -o install-kingfisher.sh
    bash ./install-kingfisher.sh --tag v2.23.0
    ```

=== "PowerShell (Windows)"

    ```powershell
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
    Invoke-WebRequest `
        -Uri 'https://raw.githubusercontent.com/mongodb/kingfisher/v2.23.0/scripts/install-kingfisher.ps1' `
        -OutFile install-kingfisher.ps1
    ./install-kingfisher.ps1 -Tag v2.23.0
    ```

For all installation options, see the [Installation Guide](installation.md).

## 2. Scan a Directory

Run this from your project directory. The Docker example above performs
the same scan without installing a local binary.

```bash
kingfisher scan . --git-history none --no-validate --no-update-check --redact --format toon
```

This checks the working tree without sending credentials to providers or
checking for updates. Omit `--git-history none` to include Git history.

Kingfisher exits `0` for no visible findings, `200` for findings and `205`
when a verified-active credential is present. See [exit codes](../usage/basic-scanning.md#exit-codes)
for errors and incomplete scans.

## 3. View Results in Your Browser

```bash
kingfisher scan . --git-history none --no-validate --no-update-check --redact --view-report
```

You can also open existing Kingfisher, Gitleaks, or TruffleHog JSON reports with `kingfisher view <report.json>`.

If you want a shareable upload-based version, the docs site also hosts the [report viewer](../features/report-viewer.md).

## 4. Show Only Live Secrets

By default Kingfisher checks supported credentials against providers. Use
these examples only with authorization for the target accounts. The following
scan shows verified-active credentials.

```bash
kingfisher scan . --only-valid --redact
```

To include live credentials plus high-signal findings such as private keys that require manual
review, use:

```bash
kingfisher scan . --validation-filter actionable --redact
```

## 5. Map the Blast Radius (aka Access Map)

Inspect the identities, permissions, and resources visible to a supported credential:

```bash
kingfisher scan . --blast-radius --redact --view-report
```

## 6. Revoke a Compromised Secret

Review the [provider’s revocation behavior](../features/revocation.md) and
coordinate rotation with the workload owner. For a GitHub PAT, pass the value
on standard input. Verify the result separately because GitHub can accept a
report before revocation completes.

```bash
kingfisher revoke --rule github-pat -
```

## 7. Scan a GitHub Organization

Set `KF_GITHUB_TOKEN` for private repositories. Include forks with `--repo-type all`.

```bash
kingfisher scan github --organization my-org --repo-type all --redact
```

## 8. Output JSON for CI/CD

```bash
kingfisher scan ./repo --redact --format json --output findings.json
```

## What's Next?

- [Basic Scanning](../usage/basic-scanning.md) — full scanning guide with all options
- [Platform Integrations](../usage/integrations.md) — GitHub, GitLab, S3, Docker, Slack, and more
- [Rules Catalog](../rules/builtin-rules.md) — browse all 617 built-in rules (530 visible detectors, 87 helpers), including 381 with validation, 160 with blast-radius analysis (134 Betterleaks v2 analyzers and 47 native access-map handlers), and 56 with direct revocation
- [Why Kingfisher Is Fast](../reference/performance.md) — how Kingfisher scans large Git histories and keeps memory use bounded
- [Custom Rules](../rules/overview.md) — load Kingfisher YAML or Betterleaks TOML and create custom detections
- [Blast Radius](../features/blast-radius.md) — blast radius mapping for 43 providers
- [Report Viewer & Triager](../features/report-viewer.md) — local and hosted viewer for Kingfisher, Gitleaks, and TruffleHog JSON reports
