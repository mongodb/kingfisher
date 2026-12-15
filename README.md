# Detect and Validate Secrets Anywhere. Map Access. Revoke Fast.

<p align="center">
  <img src="docs/kingfisher_logo.png" alt="Kingfisher Logo" width="126" height="173" />
  <br>
  <a href="https://opensource.org/licenses/Apache-2.0">
    <img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache 2.0 License" />
  </a>
  <a href="https://github.com/mongodb/kingfisher/pkgs/container/kingfisher">
    <img src="https://ghcr-badge.elias.eu.org/shield/mongodb/kingfisher/kingfisher" alt="Container downloads" />
  </a>
  <br>
  <a href="https://github.com/mongodb/kingfisher/releases">
    <img src="https://img.shields.io/github/downloads/mongodb/kingfisher/total?label=GitHub%20Downloads" alt="GitHub downloads" />
  </a>
  <a href="https://pypi.org/project/kingfisher-bin/">
    <img src="https://img.shields.io/pepy/dt/kingfisher-bin?label=PyPI%20Downloads" alt="PyPI downloads" />
  </a>
</p>

**Find leaked secrets. Validate what’s live. Map the blast radius. Revoke fast.**

Kingfisher is a fast, free, open-source secret scanner and credential response tool built in Rust. It bundles [hundreds of built in rules ](https://mongodb.github.io/kingfisher/rules/builtin-rules/) for secret detection, validates which credentials are active, maps access for supported credential types, and revokes supported secrets—all in one Apache-2.0-licensed release:

**Detect → Validate → Map → Triage → Revoke**

 - scan source code, Git history, cloud storage, container images, archives, and developer platforms
 - validate which credentials are active
 - map a leaked secret's identity, permissions, and reachable resources
 - triage findings in a browser, or output as SARIF, JSON, TOON
 - send real-time alerts to Slack, Microsoft Teams, Discord, Mattermost, Google Chat, or any JSON webhook
 - revoke supported secrets

**No Git executable required.** Kingfisher reads local Git history and staged changes
and clones repositories over HTTPS using native Rust libraries. The SDKs read local Git
repositories in-process. SSH remotes require an SSH client.

## Embed Kingfisher in Python, Node.js, or Rust

SDK detection runs offline in your process. Call validation and revocation explicitly.

<p align="center">
  <img src="docs/embeddable.png"
       alt="Kingfisher embeddable secret scanner: Detect Secrets → Validate → Map Blast Radius → Revoke. Native Python, Node.js/TypeScript and Rust SDK installs, plus CLI installation and HTML report commands."
       width="800" />
</p>

| SDK | Install | Learn more |
| --- | --- | --- |
| [Python](https://pypi.org/project/kingfisher-secret-scanner/) | `uv add kingfisher-secret-scanner` | Import `kingfisher_sdk`. See the [Python guide](docs/PYPI.md) and [examples](python/examples/). |
| [Node.js / TypeScript](https://www.npmjs.com/package/kingfisher-secret-scanner) | `npm install kingfisher-secret-scanner` | [Node guide](docs/JAVASCRIPT.md), [examples](javascript/examples/README.md), and [Workbench](javascript/examples/kingfisher-workbench/README.md) for Git history and redacted HTML reports. |
| [Rust](https://crates.io/crates/kingfisher-scanner) | `cargo add kingfisher-scanner --features validation` | Omit `--features validation` for detection only. See the [library guide](docs/LIBRARY.md), [examples](crates/kingfisher-scanner/examples/) and [revocation API](docs/LIBRARY.md#revoke-a-credential). |

## Scan Targets

Kingfisher handles local files and directories, Git repositories and history, compressed and
office-document archives, PDFs, Outlook `.msg` files, SQLite databases, Python bytecode,
Java heap dumps, Docker images, source-hosting organizations, cloud object storage,
collaboration tools, and API-development platforms.

<div align="center">

| Files / Dirs | Local Git | GitHub | GitLab | Azure Repos | Bitbucket | Gitea | Hugging Face |
|:-------------:|:----------:|:------:|:------:|:-------------:|:----------:|:------:|:-------------:|
| <img src="./docs/assets/icons/files.svg" height="40" alt="Files / Dirs"/><br/><sub>Files / Dirs</sub> | <img src="./docs/assets/icons/local-git.svg" height="40" alt="Local Git"/><br/><sub>Local Git</sub> | <img src="./docs/assets/icons/github.svg" height="40" alt="GitHub"/><br/><sub>GitHub</sub> | <img src="./docs/assets/icons/gitlab.svg" height="40" alt="GitLab"/><br/><sub>GitLab</sub> | <img src="./docs/assets/icons/azure-devops.svg" height="40" alt="Azure Repos"/><br/><sub>Azure Repos</sub> | <img src="./docs/assets/icons/bitbucket.svg" height="40" alt="Bitbucket"/><br/><sub>Bitbucket</sub> | <img src="./docs/assets/icons/gitea.svg" height="40" alt="Gitea"/><br/><sub>Gitea</sub> | <img src="./docs/assets/icons/huggingface.svg" height="40" width="40" alt="Hugging Face"/><br/><sub>Hugging Face</sub> |

| Docker | Jira | Confluence | Slack | Teams | Postman | AWS S3 | Google Cloud | Azure Blob Storage |
|:------:|:----:|:-----------:|:-----:|:-----:|:-------:|:------:|:------------:|:------------------:|
| <img src="./docs/assets/icons/docker.svg" height="40" alt="Docker"/><br/><sub>Docker</sub> | <img src="./docs/assets/icons/jira.svg" height="40" alt="Jira"/><br/><sub>Jira</sub> | <img src="./docs/assets/icons/confluence.svg" height="40" alt="Confluence"/><br/><sub>Confluence</sub> | <img src="./docs/assets/icons/slack.svg" height="40" alt="Slack"/><br/><sub>Slack</sub> | <img src="./docs/assets/icons/teams.svg" height="40" alt="Microsoft Teams"/><br/><sub>Teams</sub> | <img src="./docs/assets/icons/postman.svg" height="40" alt="Postman"/><br/><sub>Postman</sub> | <img src="./docs/assets/icons/aws-s3.svg" height="40" alt="AWS S3"/><br/><sub>AWS&nbsp;S3</sub> | <img src="./docs/assets/icons/gcs.svg" height="40" alt="Google Cloud Storage"/><br/><sub>Cloud Storage</sub> | <img src="./docs/assets/icons/azure-blob.svg" height="40" width="40" alt="Azure Blob Storage"/><br/><sub>Azure Blob Storage</sub> |

</div>

See [platform integrations](docs/INTEGRATIONS.md) for authentication, scope and
pagination, and [PDF text extraction](docs/ADVANCED.md#pdf-text-extraction) for limits.
Use [the local or hosted viewer](docs/USAGE.md#report-viewer-local-and-hosted) to
inspect Kingfisher, SARIF, Gitleaks and TruffleHog reports.

## Discover, validate, and revoke — open source options

Compare [Kingfisher, Gitleaks and TruffleHog](docs-site/docs/comparisons/index.md)
by detection scope, validation, remediation and embedding support. The
[rule catalog](docs-site/docs/rules/builtin-rules.md) lists which Kingfisher
rules include validation, blast-radius analysis (Betterleaks v2 `analyze`
expressions and native access-map handlers), or direct revocation.

## Built for Speed and Accuracy

Kingfisher recorded the lowest median detection-only runtime on each repository
in the [Gitleaks and TruffleHog benchmark](docs/COMPARISON.md#runtime-comparison-seconds).
The benchmark excludes live validation. Lower times are better.

<p align="center">
  <img src="docs/runtime-comparison.png" alt="Kingfisher runtime comparison across open source repositories" />
</p>

See the [benchmarks](docs/COMPARISON.md) for validation results, network-request counts, and
the test environment, and [deployment options](docs/DEPLOYMENT.md) for local, CI, and embedded use.
Kingfisher 2.24.0 also ships compact, un-packed native executables (**15.8–22.9 MB** across
Linux, macOS, and Windows)—**83–91% smaller** than uncompressed TruffleHog v3.100.2 binaries
and comparable to detection-only Gitleaks v8.30.1 despite bundling validation, blast-radius
mapping, and revocation. See the [binary size comparison](docs/COMPARISON.md#binary-size-comparison).

## Why Kingfisher

| Stage | What Kingfisher provides | Learn more |
|---|---|---|
| **Detect** | Vectorscan finds candidates, Rust regexes extract secrets, and rule filters and targeted HTML/CSS checks reduce false positives | [Scanning](docs/USAGE.md), [integrations](docs/INTEGRATIONS.md), [benchmarks](docs/COMPARISON.md) |
| **Validate** | Live provider checks that distinguish active credentials from static candidates | [Validation and filtering](docs/USAGE.md#display-only-secrets-confirmed-active-by-third-party-apis) |
| **Map** | Read-only blast-radius analysis for supported providers, including AWS role and GCP service-account reachability, bounded Bedrock discovery, and Google API-key probes | [Blast radius](docs/BLAST_RADIUS.md) |
| **Triage** | A local and hosted browser viewer for filtering, deduplication, prioritization, blast-radius inspection, and export | [Viewer usage](docs/USAGE.md#report-viewer-local-and-hosted), [hosted guide](https://mongodb.github.io/kingfisher/features/report-viewer/) |
| **Alert** | Real-time notifications for findings, with per-sink confidence, validation, and access-map filters | [Alert webhooks](docs/ALERTS.md) |
| **Revoke** | Conservative provider-specific containment workflows for supported credentials | [Revocation](docs/REVOCATION_PROVIDERS.md) |

See the [defender workflow](docs/DEFENDER_WORKFLOW.md) for an end-to-end example
and [deployment options](docs/DEPLOYMENT.md#ci-and-pre-commit) for CI and pre-commit checks.

## Real-Time Alerts

Send findings to the place your responders already watch. When a scan completes, Kingfisher can
POST a summary with active/inactive counts, top rules, optional per-finding details, and a link to
the full report.

```bash
# Repeat --alert-webhook to fan out; Slack and Teams are inferred from the URL hosts
kingfisher scan /path/to/repository \
    --redact \
    --alert-webhook "$SLACK_SECURITY_WEBHOOK" \
    --alert-webhook "$TEAMS_SECURITY_WEBHOOK"
```

Slack, Microsoft Teams, Discord, Mattermost, Google Chat, and generic JSON webhooks are supported.
Confidence, validation, and access-map filters plus detail levels can be set globally from the
CLI or per destination in `kingfisher.yaml`; payloads also carry stable finding fingerprints for
deduplication. Alert delivery is best-effort and never changes the scan exit code.

See the [alert webhook guide](docs/ALERTS.md) for payload formats, `--alert-*` flags, finding
filters, and configuration examples.

## Map the Blast Radius. Revoke the Credential.

For supported credentials, `--blast-radius` goes beyond a live/inactive verdict. It maps the
credential identity, recorded permissions, candidate role or service-account paths, and resource
scopes. This includes AWS role-assumption and GCP service-account impersonation analysis,
bounded Bedrock model discovery and availability checks, and exact read methods accepted by a
bounded Google API-key probe allowlist.

The HTML triager opens directly into an investigation workspace. Review active credentials and
coverage gaps, then trace each identity to policy evidence, candidate privilege paths, and recorded
resources. AWS, GCP, and Azure mappings are included in the open-source release.

![Kingfisher viewer walkthrough: inspect blast-radius evidence and trace identities to resources](docs/assets/screenshots/investigation-walkthrough.gif)

*A 10-second walkthrough of actual viewer screens using synthetic data. Prefer a still image?
Open the [AWS capability assessment](docs/assets/screenshots/blast-radius-investigation.jpg) or
[resource map](docs/assets/screenshots/blast-radius-map.jpg).*

The Blast Radius view separates observed API access from policy grants and conditional paths.
Search evidence, filter providers, or switch to the resource map. Risk explanations and coverage
gaps are included automatically using the same API results. Use `--aws-region` or
`--gcp-project` to expand discovery.
Existing report formats and legacy severity fields remain supported.

![Kingfisher shows observed AWS access and a conditional role path](docs/assets/screenshots/blast-radius-investigation.jpg)

*Screenshots use a [synthetic, credential-free report](docs/viewer/investigation-demo.json).
See the [triager workflow](docs/USAGE.md#report-viewer-local-and-hosted) and
[collection limits](docs/BLAST_RADIUS.md#risk-and-coverage).*

Kingfisher also provides explicit, defender-led revocation for supported credentials. Revocation
is opt-in and is exposed only where Kingfisher has a bounded provider workflow; responders should
always confirm the target and operational impact before containment.

## Built-in and custom rules

The [built-in catalog](docs-site/docs/rules/builtin-rules.md) contains **603 rules**
from Betterleaks, selected Veles detectors and Kingfisher (533 visible detectors and
70 hidden helpers; **360** with validation, **157** with blast-radius analysis across
**131** Betterleaks v2 `analyze` expressions and **57** native access-map handlers,
and **55** with direct revocation). These include the
[connection-string detectors](crates/kingfisher-rules/data/kingfisher-rules.md) and
[78 AI and developer infrastructure rules](custom-rules/llm-providers/).
The default `medium` threshold selects **601** rules. Add `--confidence low` to
include low-confidence rules such as `betterleaks.generic-api-key` and
`betterleaks.brave-search-api-key`. See [configured confidence](docs/RULES.md#configured-confidence).

Load your own Kingfisher YAML or Betterleaks TOML alongside the built-ins.

```sh
kingfisher scan ./src --rules-path ./my-rules
```

The [rule guide](docs/RULES.md) includes a [copyable agent prompt](docs/RULES.md#ask-an-agent-to-add-a-rule),
[positive and negative fixtures](docs/RULES.md#write-and-test-a-detection-rule),
[offline checksums](docs/RULES.md#checksum-intelligence) and [validation options](docs/RULES.md#validation-types).

## Basic Usage Demo

```bash
kingfisher scan /path/to/scan --view-report
```

The latest commit removes five synthetic credentials, including an AWS Bedrock
token and a GCP service account key. Kingfisher finds all five in Git history.
Two GitHub tokens validate as active against a local mock service.
[View the findings](docs/demos/findings-thumbnail.png).

**This demo is intentionally slowed down** so you can read each finding.
The scan summary shows the actual scan time.

![Trace an active token to its Git commit and file, then copy the Revoke and Validate commands from the report viewer](docs/kingfisher-usage-01.gif)

## Quick Start

Choose one installation method.

```bash
# Homebrew (macOS/Linux)
brew install kingfisher

# PyPI wrapper
uv tool install kingfisher-bin
```

See the [full installation guide](docs/INSTALLATION.md) for all installation methods,
installer options, and [pre-commit hook installation](docs/INSTALLATION.md#pre-commit-hooks).

The examples below use Bash syntax. Supply platform credentials through your
secret store. Local scans need no platform credentials. See the
[environment-variable reference](docs/INTEGRATIONS.md#environment-variables) for other authentication options.

Scan a local repository including Git history and open the interactive viewer.

```bash
kingfisher scan /path/to/repository --view-report
```

### Scan files and Git history

```bash
# Clone a private GitHub repository and scan its Git history (omit the token for public repositories)
KF_GITHUB_TOKEN="..." \
    kingfisher scan https://github.com/my-org/my-repo.git --format json

# Scan checked-out files without Git history or live validation
kingfisher scan /path/to/repository \
    --git-history none \
    --no-validate \
    --format json

# Scan only working-tree files modified since a timestamp
kingfisher scan /path/to/repository --git-history none \
    --modified-after 2026-04-01T12:00:00Z --format toon

# Check staged changes before committing
kingfisher scan . \
    --staged \
    --format json

# Scan an archive or an office document
kingfisher scan backup.tar.gz credentials.xlsx --format json

# Focus on configuration files and skip generated content
kingfisher scan /path/to/repository \
    --path-prefix configs/ \
    --skip-path-prefix configs/generated/ \
    --file-extension env \
    --file-extension yaml \
    --format json

# Show only live credentials and map their access
kingfisher scan /path/to/repository \
    --only-valid \
    --blast-radius \
    --format json

# Include active credentials and high-confidence assumed or locally derived secrets
kingfisher scan /path/to/repository \
    --validation-filter actionable \
    --format json
```

### Save and combine reports

```bash
# Save a JSON report and open it later
kingfisher scan /path/to/repository \
    --format json \
    --output findings.json
kingfisher view findings.json

# Export SARIF for code-scanning integrations
kingfisher scan /path/to/repository \
    --format sarif \
    --output findings.sarif

# Generate a standalone HTML audit report
kingfisher scan /path/to/repository \
    --format html \
    --output audit.html

# Import and combine Kingfisher, Gitleaks, and TruffleHog reports
kingfisher view findings.json gitleaks.json trufflehog.jsonl

# Load every supported report in a directory
kingfisher view ./reports/
```

### Scan source-hosting organizations

Use a token with read access to the repositories you want to scan. See the
[integration guide](docs/INTEGRATIONS.md) for provider-specific permissions and self-hosted endpoints.

```bash
# GitHub organization
KF_GITHUB_TOKEN="..." \
    kingfisher scan github \
        --organization my-org \
        --format json
# GitHub user and their gist history
KF_GITHUB_TOKEN="..." \
    kingfisher scan github \
        --user alice \
        --include-gists \
        --format json

# GitLab group, including nested subgroups
KF_GITLAB_TOKEN="..." \
    kingfisher scan gitlab \
        --group my-group \
        --include-subgroups \
        --include-snippets \
        --format json

# Azure Repos organization
KF_AZURE_TOKEN="..." \
    kingfisher scan azure \
        --azure-organization my-org \
        --format json

# Bitbucket workspace
KF_BITBUCKET_TOKEN="..." \
    kingfisher scan bitbucket \
        --workspace my-team \
        --include-snippets \
        --format json

# Gitea organization
KF_GITEA_TOKEN="..." KF_GITEA_USERNAME="scanner" \
    kingfisher scan gitea \
        --organization my-org \
        --format json

# Hugging Face organization
KF_HUGGINGFACE_TOKEN="..." \
    kingfisher scan huggingface \
        --huggingface-organization my-org \
        --format json

# Preview the GitHub repository scope without scanning
KF_GITHUB_TOKEN="..." \
    kingfisher scan github \
        --organization my-org \
        --list-only
```

### Scan cloud storage

For S3 and GCS, use a bucket name without `s3://` or `gs://`. Azure Blob uses a full
container URL. Use `--path-prefix` to select object names; S3 and GCS also accept
the existing `--prefix` option. Omit prefix selection to scan the whole bucket or container.

```bash
# AWS S3: whole bucket with explicit credentials
KF_AWS_KEY="..." KF_AWS_SECRET="..." \
    kingfisher scan s3 my-bucket --format json

# AWS S3: temporary credentials also require the session token
KF_AWS_KEY="..." KF_AWS_SECRET="..." KF_AWS_SESSION_TOKEN="..." \
    kingfisher scan s3 my-bucket --format json

# AWS S3: only objects under backups/production/, using a named AWS profile
kingfisher scan s3 my-bucket \
    --prefix backups/production/ \
    --profile security \
    --format json

# Google Cloud Storage: whole bucket using a service-account file
GOOGLE_APPLICATION_CREDENTIALS="/path/to/service-account.json" \
    kingfisher scan gcs my-bucket --format json

# Google Cloud Storage: only objects under exports/daily/, using existing Application Default Credentials
kingfisher scan gcs my-bucket \
    --prefix exports/daily/ \
    --format json

# Azure Blob Storage: container SAS with read (r) and list (l) permissions
KF_AZURE_STORAGE_SAS="sv=...&sp=rl&sig=..." \
    kingfisher scan azure-blob \
        https://myaccount.blob.core.windows.net/my-container --format json

# Azure Blob Storage: account-key authentication (account name is inferred for standard Azure endpoints)
KF_AZURE_STORAGE_KEY="..." \
    kingfisher scan azure-blob https://myaccount.blob.core.windows.net/my-container --format json

# Azure Blob Storage: an existing Entra access token for https://storage.azure.com/
KF_AZURE_STORAGE_TOKEN="..." \
    kingfisher scan azure-blob https://myaccount.blob.core.windows.net/my-container --format json

# Hugging Face bucket: selected paths with resumable downloads
KF_HUGGINGFACE_TOKEN="..." \
    kingfisher scan huggingface \
        --huggingface-bucket hf://buckets/my-org/data \
        --path-prefix configs/ \
        --object-cache-dir ./object-cache \
        --format json
```

Authenticate to S3 with `KF_AWS_KEY` / `KF_AWS_SECRET` or `--profile`; GCS uses Application Default
Credentials, or an explicit `--service-account /path/to/key.json`. See the [S3](docs/INTEGRATIONS.md#aws-s3) and
[GCS](docs/INTEGRATIONS.md#google-cloud-storage) guides for authentication and public-bucket examples.
Azure Blob accepts a container URL; set exactly one of the SAS, account-key, or Entra-token variables,
or omit all three for anonymous access to a public container with list/read permissions;
see the [Azure Blob guide](docs/INTEGRATIONS.md#azure-blob-storage).

Use `--path-prefix`, `--skip-path-prefix`, `--file-extension`, and `--skip-file-extension`
to select paths across local files, Git repositories, archive members, and cloud storage.
S3, GCS, Azure Blob, and Hugging Face buckets apply selection before downloading and accept
`--object-cache-dir` to resume interrupted listings and reuse unchanged content. Kingfisher rescans cached content on each run.

### Scan containers or run Kingfisher in Docker

```bash
# Scan a registry image
kingfisher scan docker ghcr.io/owasp/wrongsecrets/wrongsecrets-master:latest-master --format json

# Pull a private registry image
KF_DOCKER_TOKEN="user:password" \
    kingfisher scan docker ghcr.io/my-org/my-image:latest --format json

# Scan an image exported with docker save
kingfisher scan docker \
    --archive image.tar \
    --format json

# Run Kingfisher against the current directory without installing it
docker run \
    --rm \
    -v "$PWD":/src:ro \
    ghcr.io/mongodb/kingfisher:2.23.0@sha256:2e8dd1e9e27f533401824f73626ffb142f405c38cd3977e068dfd48272c4f61d \
    scan /src \
    --format json

# Run in Docker and serve the report viewer to the host
docker run \
    --rm \
    -v "$PWD":/src:ro \
    -p 127.0.0.1:7890:7890 \
    ghcr.io/mongodb/kingfisher:2.23.0@sha256:2e8dd1e9e27f533401824f73626ffb142f405c38cd3977e068dfd48272c4f61d \
    scan /src \
    --view-report \
    --view-report-address 0.0.0.0
```

For the Docker viewer, open [localhost:7890](http://localhost:7890) in your browser.

### Scan issues, documents, and messages

Jira and Confluence Cloud API tokens require the account email as well as the token.
For server bearer tokens, omit `KF_JIRA_USER` or `KF_CONFLUENCE_USER`. See the
[integration guide](docs/INTEGRATIONS.md) for required scopes and search behavior.

```bash
# Jira Cloud: search a project and include issue comments
KF_JIRA_USER="user@example.com" KF_JIRA_TOKEN="..." \
    kingfisher scan jira \
        --url https://example.atlassian.net \
        --jql "project = SEC" \
        --include-comments \
        --format json

# Confluence Cloud: scan pages in a space
KF_CONFLUENCE_USER="user@example.com" KF_CONFLUENCE_TOKEN="..." \
    kingfisher scan confluence \
        --url https://example.atlassian.net/wiki \
        --cql 'space = "ENG"' \
        --format json

# Slack: search messages and associated files
KF_SLACK_TOKEN="..." \
    kingfisher scan slack "api_key OR password" --format json

# Microsoft Teams: search messages
KF_TEAMS_TOKEN="..." \
    kingfisher scan teams "api_key OR password" --format json

# Postman: scan a workspace's collections and environments
KF_POSTMAN_TOKEN="..." \
    kingfisher scan postman \
        --workspace my-workspace-id \
        --format json
```

### Validate or revoke a known credential

Read the credential from standard input to keep it out of the argument list. For
example, with `GITHUB_PAT` supplied by a secret store, check a classic GitHub PAT.

```bash
printf '%s' "$GITHUB_PAT" | kingfisher validate --rule github-pat --format json -
```

For an authorized containment action, review the [provider contract](docs/REVOCATION_PROVIDERS.md)
first. For a GitHub PAT, `revoke` reports the exposed token to GitHub. An accepted
report does not confirm that the token has stopped working.

```bash
printf '%s' "$GITHUB_PAT" | kingfisher revoke --rule github-pat --format json -
```

## Common Workflows

| Goal | Start here |
|---|---|
| Run an end-to-end credential response | [Defender workflow](docs/DEFENDER_WORKFLOW.md) |
| Scan GitHub, GitLab, Azure Repos, Bitbucket, Gitea, Hugging Face, S3, GCS, Azure Blob Storage, Docker, Jira, Confluence, Slack, Teams, or Postman | [Platform integrations](docs/INTEGRATIONS.md) |
| Configure authentication and environment variables | [Environment-variable reference](docs/INTEGRATIONS.md#environment-variables) |
| Validate or revoke a known credential | [Direct validation](docs/USAGE.md#direct-secret-validation-with-kingfisher-validate), [revocation](docs/REVOCATION_PROVIDERS.md) |
| Map identity, permissions, and affected resources | [Blast-radius guide](docs/BLAST_RADIUS.md) |
| Triage one or more reports visually | [Viewer usage](docs/USAGE.md#report-viewer-local-and-hosted), [hosted guide](https://mongodb.github.io/kingfisher/features/report-viewer/) |
| Configure CI, pre-commit, or centralized scanning | [Deployment](docs/DEPLOYMENT.md), [advanced configuration](docs/ADVANCED.md) |
| Send real-time alerts to chat or webhook destinations | [Alert webhooks](docs/ALERTS.md) |
| Produce repository coverage and audit evidence | [Repository audit log](docs/AUDIT_LOG.md) |
| Track changes across saved scans | [Report comparison](docs/USAGE.md#compare-reports) |
| Suppress existing findings without hiding new ones | [Baselines](docs/BASELINE.md) |
| Write or import custom rules | [Rule authoring](docs/RULES.md), [agent prompt](docs/RULES.md#ask-an-agent-to-add-a-rule) |
| Embed the scanner in Rust, Python or JavaScript/TypeScript | [Rust library](docs/LIBRARY.md), [Python SDK](docs/PYPI.md), [Node SDK](docs/JAVASCRIPT.md) |

## Output for People and Machines

Kingfisher supports human-readable output plus TOON, JSON, JSONL, SARIF, BSON, and HTML reports.
Use JSON for structured output in scripts and integrations:

```bash
kingfisher scan /path/to/repository \
    --format json --redact \
    --no-update-check
```

Machine consumers should use structured validation outcomes and finding fingerprints rather than
parsing display labels. See [output and validation semantics](docs/USAGE.md),
[finding fingerprints](docs/FINGERPRINT.md), and the [full documentation index](docs/INDEX.md).

## Rust Embedding Examples

The [library guide](docs/LIBRARY.md#runnable-examples) includes runnable examples for
`kingfisher-core`, `kingfisher-rules`, `kingfisher-scanner`, and the `kingfisher-bin`
library. Copyable [integration recipes](docs/LIBRARY.md#integration-recipes-for-rust-projects-and-llm-agents)
cover file batches, private rules, async services, and scanning plus HTTP validation.
For example, from a repository checkout:

```sh
cargo run --locked -p kingfisher-scanner --example http_validation --features validation
```

## Verifying Releases

Before installing a pinned release, verify that your download came from Kingfisher's release
workflow and matches the version you requested. This catches tampered downloads and substitution
with an older genuine release, which matters when Kingfisher is your CI secrets gate.
Follow the [release verification steps](docs/INSTALLATION.md#verifying-release-artifacts).

## Documentation

- **[Documentation index](docs/INDEX.md):** task-oriented map of every user, operator, rule-author,
  and developer guide in the repository.
- **[Hosted documentation](https://mongodb.github.io/kingfisher/):** searchable rendered version.
- **[llms.txt](llms.txt):** compact machine-readable map of the documentation set.
- [Package publishing](docs/PUBLISHING.md) covers rule bundles, crate releases and [npm trusted publishing](docs/PUBLISHING.md#npm-publishing-with-github-actions).
- **[Architecture](docs/ARCHITECTURE.md):** codebase layout and data flow.
- **[Git clone benchmarks](docs/GIT_CLONE_BENCHMARK.md):** native Git versus Kingfisher/gix on MongoDB.
- **[Changelog](CHANGELOG.md):** release-by-release behavior changes.

## Project

Kingfisher is used in MongoDB's production security workflows and is integrated by projects such
as [Prowler](https://prowler.com/blog/whats-new-in-prowler-july-2026),
[MegaLinter](https://megalinter.io/latest/descriptors/repository_kingfisher/),
[Osmedeus](https://github.com/j3ssie/osmedeus),
[DefectDojo](https://github.com/DefectDojo/django-DefectDojo), and
[hk](https://github.com/jdx/hk). [Weblate](https://github.com/WeblateOrg/weblate) uses its
pre-commit hook. Read more about its
[lineage, evolution, and public adoption](docs/PROJECT.md).

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), report vulnerabilities through
[SECURITY.md](SECURITY.md), and file feature requests in
[GitHub Issues](https://github.com/mongodb/kingfisher/issues).

Kingfisher is licensed under the [Apache License 2.0](LICENSE).
