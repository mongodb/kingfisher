---
date: 2027-01-01
slug: hunting-secrets-outside-git
title: "Your Secrets Aren't Only in Git: Sweeping Buckets, Containers, PDFs, and Heap Dumps"
description: >
  A defender's playbook for hunting leaked credentials outside source control—
  across S3/GCS/Azure/Hugging Face buckets, Docker images, Slack/Teams/Jira/
  Confluence, archives, PDFs, Outlook .msg files, and Java heap dumps—and
  triaging mixed scanner outputs in kingfisher view.
categories:
  - Tutorials
tags:
  - cloud-storage
  - docker
  - incident-response
  - forensics
  - report-viewer
---

# Your Secrets Aren't Only in Git: Sweeping Buckets, Containers, PDFs, and Heap Dumps

Every incident responder eventually gets cast in the same sequel: *"We rotated
the secret from Git—why is someone still authenticating with it?"*

You found the leaked key in a repository, scrubbed the branch, patted everyone
on the back, and closed the ticket. Three hours later, an alert fires again—or
worse, a quarterly audit turns up a second credential you never knew existed,
peacefully lounging inside an S3 backup tarball, an old Docker image layer, an
exported PDF onboarding guide, a Jira attachment from last spring, or a JVM
`.hprof` crash dump someone saved during an out-of-memory outage.

Git is only one room in the house. Kingfisher was built to walk through the
rest of the building using the same ~10 MB binary, the same rules, and the same
validation engine—without forcing you to glue together five unpackers and three
wrapper scripts.

Here is a five-stop "beyond Git" sweep playbook you can reuse after an incident
or on a quarterly cadence.

<!-- more -->

## Stop 1: Cloud buckets (without downloading half the internet)

Pointing a naive scanner at a multi-terabyte cloud bucket is a great way to
blow your egress budget before lunch. Kingfisher scans **AWS S3**, **Google
Cloud Storage**, **Azure Blob Storage**, and **Hugging Face buckets** natively,
and lets you narrow the blast radius *before* objects are downloaded:

- `--path-prefix` / `--skip-path-prefix` keep the listing focused on high-risk
  directories (like `configs/`, `deployments/`, or `backups/`) while skipping
  noisy generated trees.
- `--file-extension` / `--skip-file-extension` filter by filename before fetch.
- `--object-cache-dir` saves page checkpoints and downloaded objects locally so
  interrupted sweeps resume cleanly and repeat scans don't pay to re-download
  unchanged files.

```bash
# AWS S3: focus on config/deploy prefixes and cache downloads for repeat runs
kingfisher scan s3 shared-ops-bucket \
  --path-prefix configs/ --path-prefix deployments/ \
  --skip-path-prefix configs/generated/ \
  --file-extension env --file-extension json --file-extension yaml \
  --skip-file-extension bak \
  --object-cache-dir ./cache/s3-state \
  --redact --format json --output ./reports/s3.json

# Google Cloud Storage
kingfisher scan gcs ops-artifacts-bucket \
  --path-prefix configs/ --file-extension env \
  --object-cache-dir ./cache/gcs-state \
  --redact --format json --output ./reports/gcs.json

# Azure Blob Storage
KF_AZURE_STORAGE_SAS="$AZURE_SAS" kingfisher scan azure-blob \
  https://myaccount.blob.core.windows.net/ops-backups \
  --path-prefix configs/ --skip-path-prefix configs/generated/ \
  --object-cache-dir ./cache/azure-state \
  --redact --format json --output ./reports/azure-blob.json

# Hugging Face buckets (great for ML training configs and dataset drops)
kingfisher scan huggingface --huggingface-bucket acme-ml/training-data \
  --path-prefix configs/ --file-extension json \
  --object-cache-dir ./cache/hf-state \
  --redact --format json --output ./reports/hf.json
```

All four storage targets share the same path-selection and caching semantics,
and you can save the shared prefix/extension filters once in `kingfisher.yaml`
so your bucket sweeps and repository scans follow the same policy.

## Stop 2: Container images and hidden layers

Deleting a `.env` file in a later `Dockerfile` `RUN` instruction makes it
disappear from the running container—and leaves it sitting right there in an
earlier image layer forever.

Kingfisher pulls and scans container image layers directly from public or
private registries, or offline from `docker save` archives:

```bash
# Scan an image directly from a registry
kingfisher scan docker private.registry.example.com/payments-api:2027.01 \
  --redact --format json --output ./reports/docker.json

# Or scan an offline tarball exported in CI / air-gapped environments
kingfisher scan docker --archive ./payments-api.tar.gz \
  --redact --format json --output ./reports/docker-tar.json
```

Because Kingfisher runs its built-in archive and document extractors on files
inside container layers too, a secret tucked inside a `.jar`, `.zip`, or config
bundle baked into layer 4 doesn't slip past.

## Stop 3: The weird files everyone else skips

This is where most post-incident sweeps quietly leave blind spots behind.
Whenever you scan a local directory, a downloaded bucket, a Git repository, or
a container image, Kingfisher automatically extracts and scans a surprisingly
wide set of non-code formats—no extra flags required:

| Artifact type | How Kingfisher inspects it | Example finding path |
| --- | --- | --- |
| **Compressed archives** (`.zip`, `.tar`, `.gz`, etc.) | Traverses nested archives up to depth 2 by default (`--extraction-depth` to adjust, `0` for unlimited). | `backup.tar.gz!prod/.env` |
| **PDF documents** | Extracts PDF page text across files, Git blobs, and archive members (even when `--no-binary` is set). | `runbook.pdf!page-4.txt` |
| **Outlook mail (`.msg`)** | Decodes message bodies *and* scans attached files—including archives inside attachments. | `mail.msg!attachments/report.zip!notes.txt` |
| **SQLite databases & Python bytecode (`.pyc`)** | Extracts text/row contents and bytecode constants within bounded memory budgets. | `state.db!...` |
| **Java heap dumps (`.hprof`, `.hprof.gz`, `.dmp`)** | Maps the dump from disk without loading multi-GB heaps into RAM, walks credential-named object fields, *and* decodes UTF-16 `char[]`/compact strings that raw `strings` or regex scans completely miss. | `oom.hprof!hprof-credentials.txt`, `oom.hprof!hprof-strings.txt` |

That Java heap-dump extractor is worth calling out twice. In raw heap memory, a
database password sitting inside a `java.lang.String` has no `password=` label
next to it—and on many JVMs it's stored in UTF-16—so ordinary scanners walk
straight past it. Kingfisher follows instance and static fields matching
credential names (`password`, `secret`, `token`, `api_key`, `keystore_pass`,
customizable via `KF_HPROF_FIELD_PATTERN`) and synthesizes context lines like:

```text
com.mchange.v2.c3p0.impl.DbAuth.password = "..."
```

Then the normal rule and validation pipeline takes over. Point Kingfisher at an
incident-artifact drop folder and let it chew through the whole pile at once:

```bash
kingfisher scan ./incident-artifacts \
  --git-history none \
  --max-file-size 1024 \
  --redact --format json --output ./reports/artifacts.json
```

*(Raise `--max-file-size` above the 256 MB default when scanning large heap
dumps, or pass `--no-limits` if you explicitly want to lift file-size, archive,
and extraction budgets while keeping network timeouts intact. If you ever need
to scrub raw logs from that same folder before sharing them with another team,
pair this with [`kingfisher redact`](./2026-12-31-redact-secrets-from-logs.md).)*

## Stop 4: Where humans actually paste secrets during outages

When production is on fire at 3 a.m., nobody opens a PR to share a temporary
token. They paste it into Slack, Teams, a Jira comment, or a Confluence
postmortem—and then "delete" it from the wiki page the next morning, forgetting
that page history and archived/trashed spaces keep receipts.

Targeted queries let you sweep all four without boiling the ocean:

```bash
# Jira: issues, comments, and changelog entries across recent tickets
KF_JIRA_USER="secops@example.com" KF_JIRA_TOKEN="$JIRA_TOKEN" \
  kingfisher scan jira \
  --url https://example.atlassian.net \
  --jql 'updated >= -30d' \
  --include-comments --include-changelog \
  --redact --format json --output ./reports/jira.json

# Confluence: include archived/trashed pages and historical page versions
KF_CONFLUENCE_USER="secops@example.com" KF_CONFLUENCE_TOKEN="$CONF_TOKEN" \
  kingfisher scan confluence \
  --url https://example.atlassian.net \
  --status archived --status trashed --space OPS --include-versions \
  --redact --format json --output ./reports/confluence.json

# Slack: searches both messages and shared files (requires a xoxp- user token
# with search:read and files:read; bot xoxb- tokens cannot call Slack search)
KF_SLACK_TOKEN="$SLACK_USER_TOKEN" \
  kingfisher scan slack "akia OR ghp_ OR xoxb- OR BEGIN PRIVATE KEY" \
  --max-results 1000 \
  --redact --format json --output ./reports/slack.json

# Microsoft Teams: searches chatMessage entities via Microsoft Graph
KF_TEAMS_TOKEN="$TEAMS_TOKEN" \
  kingfisher scan teams "password OR api_key OR akia" \
  --max-results 1000 \
  --redact --format json --output ./reports/teams.json
```

## Stop 5: Triage every report—even from other scanners—in one browser tab

At the end of a multi-surface sweep, you're holding half a dozen JSON files—and
maybe another team dropped a `gitleaks.json` or `trufflehog.jsonl` report into
the same incident folder.

Drop them all into `./reports/` and launch Kingfisher's bundled local viewer:

```bash
kingfisher view ./reports/
```

Kingfisher serves the interactive viewer on `127.0.0.1:7890` (nothing leaves
your machine; there is also a client-side
[hosted Report Viewer](../../features/report-viewer.md) that processes selected
files locally in your browser). It loads Kingfisher JSON/JSONL/SARIF, Gitleaks
JSON, and TruffleHog JSON/JSONL side by side:

- **Deduplicated triage:** Group findings by secret, rule, repository, or
  author, filter instantly with `/`, and step through items with `j`/`k` and `o`.
- **Cross-tool enrichment:** Open **More Filters & Query Builder → Enriched
  imports** to see where Gitleaks or TruffleHog matches line up with Kingfisher
  validation evidence or remediation commands.
- **Persistent triage notes:** Mark groups as remediated, false positive, or
  in progress right in browser storage while you work down the list—and jump
  straight to **Blast Radius** and **Flow Map** for any active credential
  scanned with `--blast-radius`.

## The reusable quarterly sweep checklist

1. **Cloud storage (`s3`, `gcs`, `azure-blob`, `huggingface`):** scope with
   `--path-prefix` / `--file-extension` and keep an `--object-cache-dir`.
2. **Containers (`docker`):** scan both production registry tags and offline
   build tarballs.
3. **Artifact drops (local scan):** let Kingfisher's built-in extractors handle
   nested archives, PDFs, `.msg` emails, SQLite, `.pyc`, and `.hprof` heap dumps.
4. **Collaboration surfaces (`jira`, `confluence`, `slack`, `teams`):** run
   targeted queries including comments, changelogs, and archived wiki versions.
5. **Unified triage:** drop every JSON/JSONL/SARIF output into `./reports/` and
   run `kingfisher view ./reports/`.

For provider-specific authentication options and advanced extractor budgets, see
[Platform Integrations](../../usage/integrations.md),
[Advanced Configuration](../../usage/advanced.md#notable-scan-options), and the
[Report Viewer Guide](../../features/report-viewer.md).
