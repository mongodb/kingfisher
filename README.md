# Kingfisher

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

Kingfisher is a fast, free, open-source secret scanner and credential response tool built in Rust. It bundles [hundreds of built in rules ](https://mongodb.github.io/kingfisher/rules/builtin-rules/) for secret detection, validates which credentials are active, maps access for supported credential types, and revokes supported secrets.

**Detect → Validate → Map → Triage → Revoke**

 - scan source code, Git history, cloud storage, container images, archives, and developer platforms
 - validate which credentials are active
 - map a leaked secret's identity, permissions, and reachable resources
 - triage findings in a browser, or output as SARIF, JSON, TOON
 - send real-time alerts to Slack, Microsoft Teams, Discord, Mattermost, Google Chat, or any JSON webhook
 - revoke supported secrets

In [benchmarks](docs/COMPARISON.md#runtime-comparison-seconds) across 9 popular git repositories,
Kingfisher v2.26 is **14.2x FASTER** than both Gitleaks and TruffleHog.

[Quick start](#quick-start) · [Redact logs](#redact-logs) · [Scan targets](#scan-targets) ·
[Investigate findings](#investigate-findings) · [Alerts](#send-alerts) · [SDKs](#sdks) · [Documentation](https://mongodb.github.io/kingfisher/)

## Quick start

Choose an [installation method](docs/INSTALLATION.md).

| Method | Command |
| --- | --- |
| [Homebrew](docs/INSTALLATION.md#homebrew) on macOS or Linux | `brew install kingfisher` |
| PyPI with uv | `uv tool install kingfisher-bin` |

You can also [use Docker](docs/INSTALLATION.md#run-kingfisher-in-docker)
or [download a release](https://github.com/mongodb/kingfisher/releases) and
[verify its provenance](docs/INSTALLATION.md#verifying-release-artifacts).

From your project directory, check the working tree without sending credentials to
providers. This command skips Git history, and hides secret values in
the report.

```bash
kingfisher scan /path/to/code \
    --git-history none \
    --no-validate \
    --redact
```

A scan exits with `0` for no visible findings, `200` for findings or `205` when a visible
credential is verified active. See [exit codes and partial scans](docs/USAGE.md#exit-codes)
before using the result in CI.

**By default, `scan` includes Git history and validates supported credentials.**
Keep `--no-validate` unless you have permission to make live checks. Use `--redact` to
hide values in a scan report. To rewrite the text itself, use `kingfisher redact`.

### Find a secret in Git history

```bash
kingfisher scan /path/to/code --no-validate --view-report
```

Deleting a token from a file leaves it in earlier commits. The command above
finds those occurrences without contacting providers. The demo also enables
validation against a local mock. Of five synthetic credentials found in history,
two GitHub tokens are active. Follow one to its original file and commit in the viewer.

![Trace an active token to its Git commit, then copy the Revoke and Validate commands](docs/kingfisher-usage-01.gif)

Playback is slowed down for readability. The summary shows the actual scan time.
[View the findings as a still image](docs/demos/findings-thumbnail.png) or
[reproduce the demo](docs/demos/README.md).

## SDKs

Embed Kingfisher in Python, Node.js or Rust. Detection runs offline in your process.
Call validation and revocation explicitly.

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
## Why Kingfisher

| Stage | What Kingfisher provides | Learn more |
|---|---|---|
| **Detect** | A pure-Rust SIMD engine finds candidates. Regular expressions extract secrets and rule filters reject false positives | [Scanning](docs/USAGE.md), [integrations](docs/INTEGRATIONS.md), [benchmarks](docs/COMPARISON.md) |
| **Validate** | Check which credentials are active with the provider | [Validation and filtering](docs/USAGE.md#display-only-secrets-confirmed-active-by-third-party-apis) |
| **Map** | Read-only blast-radius analysis for supported providers, including AWS role and GCP service-account reachability, bounded Bedrock discovery, and Google API-key probes | [Blast radius](docs/BLAST_RADIUS.md) |
| **Triage** | Group repeated findings, record decisions and export reports in the local or hosted viewer | [Viewer usage](docs/USAGE.md#report-viewer-local-and-hosted), [hosted guide](https://mongodb.github.io/kingfisher/features/report-viewer/) |
| **Alert** | Send scan summaries to webhooks with separate filters for each destination | [Alert webhooks](docs/ALERTS.md) |
| **Revoke** | Explicitly revoke supported credentials or report exposure to the provider | [Revocation](docs/REVOCATION_PROVIDERS.md) |

See the [defender workflow](docs/DEFENDER_WORKFLOW.md) for an end-to-end example
and [deployment options](docs/DEPLOYMENT.md#ci-and-pre-commit) for CI and pre-commit checks.

## Scan targets

Kingfisher scans files and directories, Git history, containers, cloud storage, developer
platforms and collaboration tools. It can inspect compressed archives, office documents,
[PDFs](docs/ADVANCED.md#pdf-text-extraction), Outlook `.msg` files, SQLite databases,
Python bytecode and JVM heap dumps (`.hprof`).

<div align="center">

| Files / Dirs | Local Git | GitHub | GitLab | Azure Repos | Bitbucket | Gitea | Hugging Face |
|:-------------:|:----------:|:------:|:------:|:-------------:|:----------:|:------:|:-------------:|
| <img src="./docs/assets/icons/files.svg" height="40" alt="Files / Dirs"/><br/><sub>Files / Dirs</sub> | <img src="./docs/assets/icons/local-git.svg" height="40" alt="Local Git"/><br/><sub>Local Git</sub> | <img src="./docs/assets/icons/github.svg" height="40" alt="GitHub"/><br/><sub>GitHub</sub> | <img src="./docs/assets/icons/gitlab.svg" height="40" alt="GitLab"/><br/><sub>GitLab</sub> | <img src="./docs/assets/icons/azure-devops.svg" height="40" alt="Azure Repos"/><br/><sub>Azure Repos</sub> | <img src="./docs/assets/icons/bitbucket.svg" height="40" alt="Bitbucket"/><br/><sub>Bitbucket</sub> | <img src="./docs/assets/icons/gitea.svg" height="40" alt="Gitea"/><br/><sub>Gitea</sub> | <img src="./docs/assets/icons/huggingface.svg" height="40" width="40" alt="Hugging Face"/><br/><sub>Hugging Face</sub> |

| Docker | Jira | Confluence | Slack | Teams | Postman | AWS S3 | Google Cloud | Azure Blob Storage |
|:------:|:----:|:-----------:|:-----:|:-----:|:-------:|:------:|:------------:|:------------------:|
| <img src="./docs/assets/icons/docker.svg" height="40" alt="Docker"/><br/><sub>Docker</sub> | <img src="./docs/assets/icons/jira.svg" height="40" alt="Jira"/><br/><sub>Jira</sub> | <img src="./docs/assets/icons/confluence.svg" height="40" alt="Confluence"/><br/><sub>Confluence</sub> | <img src="./docs/assets/icons/slack.svg" height="40" alt="Slack"/><br/><sub>Slack</sub> | <img src="./docs/assets/icons/teams.svg" height="40" alt="Microsoft Teams"/><br/><sub>Teams</sub> | <img src="./docs/assets/icons/postman.svg" height="40" alt="Postman"/><br/><sub>Postman</sub> | <img src="./docs/assets/icons/aws-s3.svg" height="40" alt="AWS S3"/><br/><sub>AWS&nbsp;S3</sub> | <img src="./docs/assets/icons/gcs.svg" height="40" alt="Google Cloud Storage"/><br/><sub>Cloud Storage</sub> | <img src="./docs/assets/icons/azure-blob.svg" height="40" width="40" alt="Azure Blob Storage"/><br/><sub>Azure Blob Storage</sub> |

</div>

[Files and Git](#scan-files-and-git-history) · [Organizations](#scan-source-hosting-organizations) ·
[Cloud storage](#scan-cloud-storage) · [Docker](#scan-containers-or-run-kingfisher-in-docker) ·
[Issues, documents and messages](#scan-issues-documents-and-messages)

### Scan files and Git history

**No Git executable required.** Kingfisher reads local Git history and staged changes
and clones HTTPS repositories using native Rust libraries. The SDKs read local Git
repositories in process. SSH remotes require an SSH client.

These Bash examples disable live credential validation and redact the reports.
Remote scans still connect to the source. Supply [platform credentials](docs/INTEGRATIONS.md#environment-variables)
through your secret store and grant read access only to the targets you want to scan.

```bash
# Scan a private GitHub repository with KF_GITHUB_TOKEN set in the environment
kingfisher scan https://github.com/my-org/my-repo.git --no-validate --redact --format json

# Search local history, including files deleted from the working tree
kingfisher scan /path/to/code --no-validate --redact --format json

# Scan only working-tree files modified since a timestamp
kingfisher scan /path/to/code --git-history none --modified-after 2026-04-01T12:00:00Z \
    --no-validate --redact --format toon

# Check what you are about to commit
kingfisher scan /path/to/code --staged --no-validate --redact --format toon

# Inspect an archive and a spreadsheet
kingfisher scan backup.tar.gz credentials.xlsx --no-validate --redact --format json

# Focus on configuration files and skip generated content
kingfisher scan /path/to/code --path-prefix configs/ --skip-path-prefix configs/generated/ \
    --file-extension env --file-extension yaml --no-validate --redact --format json
```

### Scan source-hosting organizations

Use the [integration guide](docs/INTEGRATIONS.md) to choose token permissions and
configure self-hosted endpoints. Preview the repository list with `--list-only`.

```bash
# GitHub (KF_GITHUB_TOKEN) — preview the scope, then scan the organization
kingfisher scan github --organization my-org --list-only
kingfisher scan github --organization my-org --no-validate --redact --format json

# Include a GitHub user's gist history
kingfisher scan github --user alice --include-gists --no-validate --redact --format json

# GitLab (KF_GITLAB_TOKEN) — include nested subgroups and snippets
kingfisher scan gitlab --group my-group --include-subgroups --include-snippets \
    --no-validate --redact --format json

# Azure Repos (KF_AZURE_TOKEN)
kingfisher scan azure --azure-organization my-org --no-validate --redact --format json

# Bitbucket (KF_BITBUCKET_TOKEN)
kingfisher scan bitbucket --workspace my-team --include-snippets \
    --no-validate --redact --format json

# Gitea (KF_GITEA_TOKEN and KF_GITEA_USERNAME)
kingfisher scan gitea --organization my-org --no-validate --redact --format json

# Hugging Face (KF_HUGGINGFACE_TOKEN)
kingfisher scan huggingface --huggingface-organization my-org \
    --no-validate --redact --format json
```

### Scan cloud storage

Use a bucket name for [S3](docs/INTEGRATIONS.md#aws-s3) and
[Google Cloud Storage](docs/INTEGRATIONS.md#google-cloud-storage), a full container URL for
[Azure Blob Storage](docs/INTEGRATIONS.md#azure-blob-storage) and an `hf://buckets/` URL for
[Hugging Face](docs/INTEGRATIONS.md#hugging-face). Omit prefix filters to scan the entire bucket or container.

```bash
# S3 with KF_AWS_KEY and KF_AWS_SECRET (add KF_AWS_SESSION_TOKEN for temporary credentials)
kingfisher scan s3 my-bucket --no-validate --redact --format json

# S3 with a named AWS profile, restricted to one prefix
kingfisher scan s3 my-bucket --profile security --prefix backups/production/ \
    --no-validate --redact --format json

# Google Cloud Storage with a service account
GOOGLE_APPLICATION_CREDENTIALS="/path/to/service-account.json" \
    kingfisher scan gcs my-bucket --no-validate --redact --format json

# Use existing Application Default Credentials for one prefix
kingfisher scan gcs my-bucket --prefix exports/daily/ --no-validate --redact --format json

# Azure Blob Storage with one of the authentication methods below
kingfisher scan azure-blob https://myaccount.blob.core.windows.net/my-container \
    --no-validate --redact --format json

# Hugging Face with KF_HUGGINGFACE_TOKEN and a local cache for resumable downloads
kingfisher scan huggingface --huggingface-bucket hf://buckets/my-org/data \
    --path-prefix configs/ --object-cache-dir ./object-cache \
    --no-validate --redact --format json
```

For Azure Blob Storage, set one of the following variables. For a public container
that permits anonymous listing and reading, omit all three.

| Variable | Credential |
| --- | --- |
| `KF_AZURE_STORAGE_SAS` | Container SAS with read (`r`) and list (`l`) permissions |
| `KF_AZURE_STORAGE_KEY` | Account key. Kingfisher infers the account name for standard Azure endpoints. |
| `KF_AZURE_STORAGE_TOKEN` | Entra access token for `https://storage.azure.com/` |

Use `--path-prefix`, `--skip-path-prefix`, `--file-extension`, and `--skip-file-extension`
to select paths across local files, Git repositories, archive members, and cloud storage.
S3, GCS, Azure Blob, and Hugging Face buckets apply selection before downloading and accept
`--object-cache-dir` to resume interrupted listings and reuse unchanged content. Kingfisher rescans cached content on each run.

### Scan containers or run Kingfisher in Docker

Use the [Docker integration](docs/INTEGRATIONS.md#docker) to inspect a registry image
or a local archive. For private registries, supply `KF_DOCKER_TOKEN` in `username:password` format.

```bash
# Pull a registry image
kingfisher scan docker ghcr.io/my-org/my-image:latest --no-validate --redact --format json

# Inspect an image exported with docker save
kingfisher scan docker --archive image.tar --no-validate --redact --format json
```

To [run Kingfisher in Docker](docs/INSTALLATION.md#run-kingfisher-in-docker), mount the
source directory read-only. This example pins the image by digest.

```bash
image=ghcr.io/mongodb/kingfisher:2.23.0@sha256:2e8dd1e9e27f533401824f73626ffb142f405c38cd3977e068dfd48272c4f61d

docker run --rm -v "$PWD":/src:ro "$image" \
    scan /src --no-validate --redact --format json

# Serve the viewer only on the host's loopback interface
docker run --rm -v "$PWD":/src:ro -p 127.0.0.1:7890:7890 "$image" \
    scan /src --no-validate --redact --view-report --view-report-address 0.0.0.0
```

Open [localhost:7890](http://localhost:7890) in your browser.

### Scan issues, documents, and messages

For Jira and Confluence Cloud, set the account email and API token. For server
bearer tokens, omit `KF_JIRA_USER` or `KF_CONFLUENCE_USER`. See the
[integration guide](docs/INTEGRATIONS.md) for required scopes and search behavior.

```bash
# Jira Cloud (KF_JIRA_USER and KF_JIRA_TOKEN) — include issue comments
kingfisher scan jira --url https://example.atlassian.net \
    --jql 'project = SEC' --include-comments --no-validate --redact --format json

# Confluence Cloud (KF_CONFLUENCE_USER and KF_CONFLUENCE_TOKEN)
kingfisher scan confluence --url https://example.atlassian.net/wiki \
    --cql 'space = "ENG"' --no-validate --redact --format json

# Slack messages and associated files (KF_SLACK_TOKEN)
kingfisher scan slack "api_key OR password" --no-validate --redact --format json

# Microsoft Teams messages (KF_TEAMS_TOKEN)
kingfisher scan teams "api_key OR password" --no-validate --redact --format json

# Postman workspace collections and environments (KF_POSTMAN_TOKEN)
kingfisher scan postman --workspace my-workspace-id --no-validate --redact --format json
```

## Investigate findings

Open the [synthetic report](docs/viewer/investigation-demo.json) from a checkout to
try the [HTML triager](docs/USAGE.md#report-viewer-local-and-hosted) without scanning
a repository or contacting a provider.

```bash
kingfisher view docs/viewer/investigation-demo.json
```

![Overview showing nine synthetic findings, five active credentials and triage progress](docs/assets/screenshots/triager-overview.jpg)

Start in **Overview** and select **Active** in **Findings**. Search by rule, path,
repository or commit. Open a finding to check its validation evidence, follow the
link to the affected line, assign a triage status and record an owner or ticket.
Triage decisions apply to the secret group and stay in the browser.

### Save and combine reports

```bash
# Save redacted findings and open them later
kingfisher scan /path/to/code --no-validate --redact --format json --output findings.json
kingfisher view findings.json

# Export SARIF for code scanning or generate a standalone HTML report
kingfisher scan /path/to/code --no-validate --redact --format sarif --output findings.sarif
kingfisher scan /path/to/code --no-validate --redact --format html --output audit.html

# Combine Kingfisher, Gitleaks and TruffleHog reports
kingfisher view findings.json gitleaks.json trufflehog.jsonl

# Load supported reports directly inside a directory
kingfisher view ./reports/
```

The viewer accepts JSON, JSONL, NDJSON and SARIF reports. Use `--redact` when
generating reports to share. Masking values on screen still leaves the original
data in an unredacted report.

### Check active credentials and map access

With authorization for the target accounts, validate credentials and show only active
findings. `--blast-radius` makes additional provider requests to identify permissions
and reachable resources. `--view-report` opens the results in your browser.

```bash
kingfisher scan /path/to/code --redact --only-valid --blast-radius --view-report
```

To include high-confidence assumed or locally derived findings alongside active
credentials, use `--validation-filter actionable`.

```bash
kingfisher scan /path/to/code --redact --validation-filter actionable --format json
```

Depending on the provider, Kingfisher can identify AWS role-assumption paths,
GCP service-account impersonation paths and Azure resource scopes. It also supports
bounded Bedrock model discovery and read-only Google API key probes. Use
`--aws-region` or `--gcp-project` to scope the corresponding native checks.

![Compare observed AWS access with a conditional role path, then trace four resources in Flow Map](docs/assets/screenshots/investigation-walkthrough.gif)

In **Blast Radius**, select **AWS** and expand **Authorization evidence & probes**.
In this example, the scanner observed `ListBuckets` access. The `sts:AssumeRole`
path is conditional. Switch to **Flow Map** to see which resources were recorded
for that identity.

[View the evidence](docs/assets/screenshots/blast-radius-investigation.jpg) ·
[Open the resource map](docs/assets/screenshots/blast-radius-map.jpg) ·
[Watch the walkthrough](docs/kingfisher-usage-access-map-02.mp4) ·
[Review coverage limits](docs/BLAST_RADIUS.md#risk-and-coverage)

### Validate or revoke a known credential

Read the credential from standard input to keep it out of the argument list. For a
classic GitHub token supplied by your secret store, run the following authorized check.

```bash
printf '%s' "$GITHUB_PAT" | kingfisher validate --rule github-pat --format json -
```

Revocation is a separate, explicit action. Confirm the target and impact in the
[provider guide](docs/REVOCATION_PROVIDERS.md) before using [`kingfisher revoke`](docs/USAGE.md#direct-secret-revocation-with-kingfisher-revoke).
For example, GitHub accepts exposure reports for personal access tokens. An accepted
report alone does not confirm that the token has stopped working.

If authorized, report the exposure with this command, then repeat the validation
check above to verify the outcome.

```bash
printf '%s' "$GITHUB_PAT" | kingfisher revoke --rule github-pat --format json -
```

## Send alerts

When a scan finishes, Kingfisher can send a summary with counts, top rules,
optional finding details and a report link. Repeat `--alert-webhook` to notify
multiple destinations. Preview the payloads locally first.

```bash
kingfisher scan /path/to/code --no-validate --redact --alert-dry-run \
    --alert-webhook "$SLACK_SECURITY_WEBHOOK" \
    --alert-webhook "$TEAMS_SECURITY_WEBHOOK"
```

Remove `--alert-dry-run` to deliver the alerts. Slack, Microsoft Teams, Discord,
Mattermost, Google Chat and generic JSON webhooks are supported. Set filters by
confidence, validation outcome or access mapping for all destinations on the CLI
or for each destination in `kingfisher.yaml`. Use fingerprints to deduplicate alerts.
Delivery failures leave the scan exit code unchanged.

See the [webhook guide](docs/ALERTS.md) for formats, filters and configuration examples.

## Built-in and custom rules

The [catalog](docs-site/docs/rules/builtin-rules.md) includes **617 rules** from Betterleaks,
Veles and Kingfisher. Of these, 530 are visible detectors and 87 are helpers. The catalog
lists which rules support validation (381), blast-radius analysis (160) and direct
revocation (56). Access mapping uses 134 Betterleaks `analyze` expressions and 47
native handlers, with some rules supporting both. Explore the
[connection-string detectors](crates/kingfisher-rules/data/kingfisher-rules.md)
and [78 AI and developer infrastructure rules](custom-rules/llm-providers/).

The default `medium` [confidence threshold](docs/RULES.md#configured-confidence)
selects 615 rules. Add `--confidence low` to include `betterleaks.generic-api-key`
and `betterleaks.brave-search-api-key`.

Load your own Kingfisher YAML or Betterleaks TOML alongside the built-ins.

```bash
kingfisher scan ./src --rules-path ./my-rules --format toon
```

The [rule guide](docs/RULES.md) includes a [copyable agent prompt](docs/RULES.md#ask-an-agent-to-add-a-rule),
[positive and negative fixtures](docs/RULES.md#write-and-test-a-detection-rule),
[offline checksums](docs/RULES.md#checksum-intelligence) and [validation options](docs/RULES.md#validation-types).

### Rust embedding examples

The [library guide](docs/LIBRARY.md#runnable-examples) includes runnable examples for
`kingfisher-core`, `kingfisher-rules`, `kingfisher-scanner`, and the `kingfisher-bin`
library. Copyable [integration recipes](docs/LIBRARY.md#integration-recipes-for-rust-projects-and-llm-agents)
cover file batches, private rules, async services, and scanning plus HTTP validation.
See also [offline text and stream redaction](docs/LIBRARY.md#offline-text-and-stream-redaction).
Run the HTTP validation example from a checkout.

```sh
cargo run --locked -p kingfisher-scanner --example http_validation --features validation
```

## Automate scans

Use TOON for agents, JSON or JSONL for scripts, SARIF for code scanning and HTML
for standalone reports. Human-readable output and BSON are also available.

```bash
kingfisher scan /path/to/code \
    --format json \
    --redact \
    --no-validate \
    --no-update-check
```

Use [structured validation outcomes](docs/USAGE.md) and
[finding fingerprints](docs/FINGERPRINT.md) to track issues across runs.
See [pre-commit hooks](docs/INSTALLATION.md#pre-commit-hooks) and
[scanning changes in CI](docs/USAGE.md#scan-changes-in-ci-pipelines).

## Redact logs

Defenders can use `kingfisher redact` to mask detected secrets before sharing incident
logs with other teams, forwarding application logs to a SIEM, or attaching debug output
to a vendor support ticket.
[Walk through all three scenarios](docs-site/docs/blog/posts/2026-12-31-redact-secrets-from-logs.md).

The command runs offline. By default, it reads files or standard input line by line
and writes the redacted text to standard output. Try a synthetic token.

```bash
printf 'level=info token=ghp_%s request=42\n' 'M8t6Ry3dB9qF2cK7hJ4vL5pN1xZ0sU6wE8aD' |
  kingfisher redact
```

```text
level=info token=[REDACTED] request=42
```

**Follow a live log.** On macOS or Linux, `tail` follows new lines across rotation.
Only the stream is redacted. The file on disk still contains the original text.

```bash
tail -n 0 -F ./app.log | kingfisher redact --resilient
```

`--resilient` keeps the pipeline running on malformed or oversized lines. It can miss
matches that span processing windows. Omit it to stop on these input errors.

**Redact a file of any size.** Files stream line by line by default, so large logs work
without extra flags. The default 32 MiB memory safeguard applies per line (including its
line ending), and multiline PEM private keys remain protected across lines.

```bash
kingfisher redact app.log --output app.redacted.log --stats
```

Pass `--whole` when you explicitly want multiline detection across a file (up to the
32 MiB record limit), such as a multiline YAML or JSON config:

```bash
kingfisher redact --whole secret-config.yaml --output secret-config.redacted.yaml
```

Keep all rules for broad coverage, or [select rule IDs and families](docs/USAGE.md#select-redaction-rules)
with `--rule` and `--exclude-rule`. Save these choices in a
[configuration file](docs/CONFIG.md#offline-redaction) and pass it with `--config`.

**Replace a rotated log in place.** In a directory you control, wait until all writers
have closed the regular file. Write a new file, then rename it only if redaction succeeds.

```bash
log=./app.log.1
kingfisher redact "$log" --output "$log.redacted" --stats &&
  mv -f "$log.redacted" "$log"
```

Never redirect output back to the input with `>`. The shell would truncate it first.
`--output` refuses to overwrite an existing file. The new file belongs to the user running
the command (mode `0600` on Unix). See [log redaction](docs/USAGE.md#stream-live-application-logs)
for application pipelines, numbered placeholders and [file replacement precautions](docs/USAGE.md#replace-a-rotated-log-in-place).

### Common workflows

| Goal | Start here |
|---|---|
| Run an end-to-end credential response | [Defender workflow](docs/DEFENDER_WORKFLOW.md) |
| Scan GitHub, GitLab, Azure Repos, Bitbucket, Gitea, Hugging Face, S3, GCS, Azure Blob Storage, Docker, Jira, Confluence, Slack, Teams, or Postman | [Platform integrations](docs/INTEGRATIONS.md) |
| Configure authentication and environment variables | [Environment-variable reference](docs/INTEGRATIONS.md#environment-variables) |
| Validate or revoke a known credential | [Direct validation](docs/USAGE.md#direct-secret-validation-with-kingfisher-validate), [revocation](docs/REVOCATION_PROVIDERS.md) |
| Map identity, permissions, and affected resources | [Blast-radius guide](docs/BLAST_RADIUS.md) |
| Triage one or more reports visually | [Viewer usage](docs/USAGE.md#report-viewer-local-and-hosted), [hosted guide](https://mongodb.github.io/kingfisher/features/report-viewer/) |
| Configure CI, pre-commit, or centralized scanning | [Deployment](docs/DEPLOYMENT.md), [advanced configuration](docs/ADVANCED.md) |
| Send scan alerts to chat or webhook destinations | [Alert webhooks](docs/ALERTS.md) |
| Produce repository coverage and audit evidence | [Repository audit log](docs/AUDIT_LOG.md) |
| Track changes across saved scans | [Report comparison](docs/USAGE.md#compare-reports) |
| Suppress existing findings without hiding new ones | [Baselines](docs/BASELINE.md) |
| Write or import custom rules | [Rule authoring](docs/RULES.md), [agent prompt](docs/RULES.md#ask-an-agent-to-add-a-rule) |
| Embed the scanner in Rust, Python or JavaScript/TypeScript | [Rust library](docs/LIBRARY.md), [Python SDK](docs/PYPI.md), [Node SDK](docs/JAVASCRIPT.md) |

## Performance and comparisons

### Git history scan times

Across [nine Git histories](docs/COMPARISON.md#runtime-comparison-seconds), Kingfisher v2.26
delivered a **14.2× median speedup** over both Gitleaks and TruffleHog OSS in detection-only scans.

Each bar shows the median of five runs. The sum of Kingfisher's medians fell from
247 seconds (4m 7s) in 2.20.0 to 122 seconds (2m 2s) in 2.26.0.

![Median detection time in seconds for Kingfisher, Gitleaks and TruffleHog](docs/runtime-comparison.png)

See the [test environment and validation results](docs/COMPARISON.md) and the
[separate NoseyParker comparison](docs/COMPARISON.md#kingfisher-vs-noseyparker).
[Compare Kingfisher, Gitleaks and TruffleHog](docs-site/docs/comparisons/index.md)
by detection scope, validation, remediation and SDK support.

### Log redaction

We timed three runs of `kingfisher redact` on 1 GiB files.
The table shows median elapsed time, including startup and writing the redacted file.

| 1 GiB log | macOS arm64 | macOS x64 | Linux x64 | Windows x64 |
| --- | ---: | ---: | ---: | ---: |
| Token every 128 lines | 1.44 s | 5.67 s | 2.81 s | 2.49 s |
| Token every 8 lines | 4.39 s | 13.86 s | 10.97 s | 7.40 s |

<sub>The 128-byte log lines used a repeated synthetic token. Tests ran on an M4 Max, an Intel Mac mini and two EC2 virtual machines.</sub>

See [redaction benchmarks and hardware](docs/PERFORMANCE.md#offline-log-redaction)
for live pipe latency, throughput with varying tokens and peak memory.

### Binary sizes

| Linux executable | Kingfisher 2.26.0 | Gitleaks 8.30.1 | TruffleHog 3.100.2 (UPX) |
|---|---:|---:|---:|
| x64 | 10.2 MB | 22.0 MB | 38.1 MB |
| arm64 | 8.3 MB | 20.8 MB | 32.2 MB |

See [binary sizes on all six platforms](docs/COMPARISON.md#binary-size-comparison),
[how the SIMD engine works](docs/PERFORMANCE.md) and [Git clone benchmarks](docs/GIT_CLONE_BENCHMARK.md).

## Verifying releases

Before installing a pinned release, verify that your download came from Kingfisher's release
workflow and matches the version you requested. This catches tampered downloads and substitution
with an older genuine release, which matters when Kingfisher is your CI secrets gate.
Follow the [release verification steps](docs/INSTALLATION.md#verifying-release-artifacts).

## Documentation

- [Documentation index](docs/INDEX.md) · [Hosted guides](https://mongodb.github.io/kingfisher/) · [llms.txt](llms.txt)
- [CLI usage](docs/USAGE.md) · [Advanced configuration](docs/ADVANCED.md) · [Architecture](docs/ARCHITECTURE.md)
- [Changelog](CHANGELOG.md) · [Package publishing](docs/PUBLISHING.md) · [npm trusted publishing](docs/PUBLISHING.md#npm-publishing-with-github-actions)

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
