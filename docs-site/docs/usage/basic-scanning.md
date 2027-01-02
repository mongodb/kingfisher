---
title: "Basic Scanning"
description: "Learn how to scan files, Git repos, and platforms for secrets with Kingfisher. Includes output formats, filtering, and validation options."
---

# Usage Guide

Start with a local scan of the working tree. These flags disable live validation
and update checks, redact captured values and format results for an agent.

```bash
kingfisher scan . --git-history none --no-validate --no-update-check --redact --format toon
```

By default, Kingfisher includes Git history and validates supported credentials.
Use live validation only for accounts you are authorized to check. To test a
new detector in isolation, see [Custom Rules](../rules/overview.md).

## Table of Contents

- [Basic Examples](#basic-examples)
  - [Preview a scan](#preview-a-scan)
  - [Filter by validation outcome](#display-only-secrets-confirmed-active-by-third-party-apis)
  - [Compare reports](#compare-reports)
  - [Validate a known credential](#direct-secret-validation-with-kingfisher-validate)
  - [Revoke a known credential](#direct-secret-revocation-with-kingfisher-revoke)
  - [Redact text or log streams offline](#offline-text-and-log-stream-redaction-with-kingfisher-redact)
  - [Scan changes in CI](#scan-changes-in-ci-pipelines)
- [Scanning Platform-Specific Targets](#scanning-platform-specific-targets)
  - [AWS S3](#aws-s3)
  - [Google Cloud Storage](#google-cloud-storage)
  - [Azure Blob Storage](#azure-blob-storage)
  - [Docker Images](#docker-images)
  - [GitHub](#github)
  - [GitLab](#gitlab)
  - [Azure Repos](#azure-repos)
  - [Gitea](#gitea)
  - [Bitbucket](#bitbucket)
  - [Hugging Face](#hugging-face)
  - [Jira](#jira)
  - [Confluence](#confluence)
  - [Slack](#slack)
  - [Microsoft Teams](#microsoft-teams)
  - [Postman](#postman)
- [TLS Certificate Validation](#tls-certificate-validation)
- [SSRF Protection](#ssrf-protection)
- [Understanding the Scan Summary](#understanding-the-scan-summary)
- [Environment Variables](#environment-variables)
- [Exit Codes](#exit-codes)

---

## Basic Examples

Kingfisher scans UTF-8 and common binary inputs directly, and automatically decodes UTF-16 and
UTF-32 files (little- or big-endian, with or without a BOM) before applying secret rules. This
covers common Windows-produced files such as PowerShell output and `.reg` files. ASCII-compatible
encodings such as Latin-1, GBK, and Shift-JIS do not require transcoding for ASCII secrets.

> **Note:** `kingfisher scan` detects whether the input is a Git repository or a plain directory, no extra flags required.

### Preview a scan

Use `--preview` to see the inputs, filters, and rules Kingfisher would use with your
CLI options and project config.

```bash
kingfisher scan ./repo --config ./kingfisher.yaml --preview
kingfisher scan github --organization example-org --preview
```

The preview lists the requested local paths or remote scopes, including applicable Git history
and path filters. It shows selected rule IDs, dependency helpers, and the reason for each rule's
internal-IP grant. For remote sources, the actual repositories and files are discovered during a
scan. Source URLs omit embedded credentials, query strings, and fragments.

Preview prints text to stdout. It exits before reading scan input or stdin, checking for updates,
fetching remote sources, or running validation. Preview creates no finding report, audit log,
rule cache, or clones. It cannot be combined with `--list-only` or `--self-update`.

### Live progress and final counts

Interactive scans display a live progress line on **stderr**:

```text
⠸ scanning   663,204 inputs · 19.04 GB · 613.2 MB/s · 103,411 findings · 00:31
⠸ validating 1,188/1,235 findings checked · 137,799 findings · 01:54
```

The `findings` total counts reportable **occurrences** as they are discovered,
after detection filters but before final deduplication. It can therefore exceed
the final report's deduplicated count. Hidden component helpers are excluded unless
`--include-hidden-findings` is enabled. Validation progress counts reportable
findings checked, not provider requests or credentials confirmed active.
Concurrent scanning and validation share the live total; report deduplication and
machine-readable stdout remain unchanged. Quiet and non-interactive runs do not
emit the live progress line.

### Scan with secret validation

The target can be a file, directory or Git repository. Add `--git-history none`
to limit a local checkout to its working tree.

```bash
kingfisher scan /path/to/code
```

### Scan a directory containing multiple Git repositories

```bash
kingfisher scan /projects/repositories
```

### Scan a Git repository without validation

```bash
kingfisher scan ~/src/myrepo --no-validate
```

To [review likely placeholders](../usage/advanced.md#review-likely-placeholders) as well,
add `--no-safe-list`. Your `--skip-word` and `--skip-regex` filters still apply.

### Scan a remote repository over HTTPS or SSH

```bash
kingfisher scan https://github.com/org/repo.git --format toon
kingfisher scan ssh://git@github.com/org/repo.git --format toon
kingfisher scan git@github.com:org/repo.git --format toon
```

HTTPS cloning is native and needs no Git installation. SSH uses OpenSSH's `ssh`
executable with existing keys or an agent and trusted `known_hosts` entries;
interactive authentication is not supported. HTTPS provider tokens do not replace
SSH keys. Neither transport requires a local Git executable.

### Display only secrets confirmed active by third-party APIs

```bash
kingfisher scan /path/to/repo --only-valid
```

`--only-valid` is an alias for `--validation-filter active`. Use only one
of these flags per scan. The `actionable` filter also includes assumed-valid
and locally derived findings.

```bash
kingfisher scan /path/to/repo --validation-filter actionable
```

| Filter | Included outcomes |
|---|---|
| `all` | Every finding (default) |
| `active` | `verified_active` only |
| `actionable` | `verified_active`, `assumed`, and `locally_derived` |

In JSON and JSONL, use `finding.validation.outcome` for automation instead of parsing the display
label or inferring state from an HTTP response:

```json
{
  "finding": {
    "validation": {
      "outcome": "assumed",
      "status": "Assumed Valid (Not Live-Validated)",
      "response": ""
    }
  }
}
```

TOON emits the same value as `validation_outcome`; SARIF stores it in each result location's
`properties.validation_outcome`. See [Finding Validation Statuses](#finding-validation-statuses)
for all outcome values.

### Output JSON and capture to a file

```bash
kingfisher scan ./repo --format json --output kingfisher.json --redact
```

JSON, SARIF, HTML and TOON each produce one complete document on stdout, including
parallel multi-repository scans. Read the JSON summary at `metadata.summary`. Use
`--format jsonl` for streaming records. With structured formats, `--rule-stats`
writes its diagnostics to stderr. When `--output` saves a report to disk, the CLI
can still print a separate summary to stdout unless you pass `--quiet`.

Remote repository scans include the provider-issued ID as
`finding.git_metadata.repository_id` when available, alongside `repository_url`.
TOON exposes the same value as `git_repository_id`.

| Provider | Repository ID type |
| --- | --- |
| GitHub / GitHub Enterprise | Numeric repository ID |
| GitLab (including self-hosted) | Numeric project ID |
| Gitea | Numeric repository ID |
| Bitbucket Cloud | UUID string |
| Bitbucket Server / Data Center | Numeric repository ID |
| Azure Repos | GUID string |
| Hugging Face models, datasets, Spaces | Opaque `_id` string (not the mutable `owner/name`) |

Provider IDs distinguish forks from their source repositories and, unlike URLs,
identify repositories across renames. Scope IDs to the provider and hosting
instance; they are not globally unique across SCMs. Identical findings from
repositories with distinct known IDs remain separate in combined reports.
Discovery reuses IDs from API
responses, including GitHub contributor/public-event and GitLab contributor
discovery. Explicit `--git-url` targets use a best-effort lookup only on the
configured provider instance. Public clone/API host aliases are accepted only
when that provider's API URL is also public; configuring a self-hosted API skips
lookups for that provider's public-host repositories. Configure the matching API/base
URL for self-hosted targets. Hugging Face explicit resource selectors also use a
best-effort lookup when discovery did not supply `_id`.

If metadata is unavailable, the field is omitted and scanning continues. Local
checkout scans omit the ID without querying provider metadata, as do gists, snippets, and generic
Git servers without a supported repository metadata API.

### Output TOON for LLM and agent workflows

```bash
kingfisher scan . --format toon --redact --no-validate --no-update-check
```

TOON puts the scan summary first and flattens each finding into a row.
Keep `--redact` when passing results to an agent. Paths and metadata may
still be sensitive.

### Output SARIF directly to disk

Use `--format sarif` to export a stable, supported SARIF 2.1.0 report for code scanning.

```bash
kingfisher scan /path/to/repo --format sarif --output findings.sarif
```

### Generate an auditor-friendly HTML report

```bash
kingfisher scan /path/to/repo --format html --output kingfisher-audit.html
```

The HTML audit report is standalone and includes scan metadata designed for evidence workflows,
including scan timestamp, sanitized CLI arguments, version, finding summary counts, and a
Repository Coverage table for Git scans. Repository and finding tables support client-side search,
status/confidence filters, and sortable columns. All styles and JavaScript are embedded in the
single output file; long remediation commands are collapsed until opened.
When printed from the browser, the scrolling frame is removed, the page switches to landscape,
table headers repeat across pages, and command details expand. Active filters are respected.

### Record repository coverage and lifecycle events

Structured repository reports include an audit manifest with eligible repositories, fetch and scan
outcomes, lifecycle timing, resolved tip SHA, Git scan scope/boundary, and per-repository scan
volume. Add `--audit-log` to incrementally flush the same lifecycle transitions as JSON Lines:

```bash
kingfisher scan github --organization my-org \
  --audit-log repository-events.jsonl \
  --format json --output kingfisher.json
```

This is especially useful for long-running source-host scans because the event stream shows the
last completed transition even if the process is interrupted. See [Repository Scan Audit Log](../features/repository-audit.md)
for schema, format locations, security guidance, and Git coverage semantics. In that guide, **Tip
SHA** means the exact commit hash Kingfisher pinned when the scan started—a version bookmark. Git
history has branches and merges, so “last commit scanned” can be ambiguous; the report instead
shows the tip, an optional older diff boundary, and the scope of files/history that were eligible.

### Blast Radius (aka Access Map) outputs and viewer

Add `--blast-radius` (alias `--access-map`) to inspect a supported credential’s
identity, permissions and resources. This makes additional network requests.
Use it only when authorized to inspect the account. Results are best effort
and can include conditional permissions and gaps in coverage.

```bash
kingfisher scan ./repo --blast-radius --redact --format json --output kingfisher.json
kingfisher view kingfisher.json
```

The JSON report stores mappings in the top-level `access_map` array. Match
an entry’s `finding_fingerprints` to `findings[].finding.fingerprint`.
AWS and GCP entries can include policy evidence and probe outcomes in
`provider_metadata.authorization_evidence`. See [Blast Radius](../features/blast-radius.md)
for provider coverage and limits.

For a single known credential, `kingfisher blast-radius` can open the same interactive viewer directly:

```bash
printf '%s' 'ghp_example0000000000000000000000000000' \
  | kingfisher blast-radius \
      --rule betterleaks.github-pat \
      - \
      --view-report

# GitHub PAT file mapping also supports the viewer
printf '%s' 'ghp_example0000000000000000000000000000' > ./github.token
kingfisher blast-radius github ./github.token --view-report
```

Use `--format html` when you want a standalone static HTML document instead of the local interactive viewer.

### View blast-radius reports locally

```bash
kingfisher view kingfisher.json
```

The `view` subcommand serves the bundled viewer at `127.0.0.1:7890`. Pass a report path
to open it in your browser automatically. With no path, open the printed URL and choose
**Open Report Files**. If port 7890 is in use, pass `--port <PORT>`. Keep the default
loopback address for private reports. Using `--address 0.0.0.0` exposes the server to
other hosts that can reach it.

You can pass multiple files or a directory to combine reports. The viewer reads only
the top level of a directory and skips unsupported files. It collapses duplicate records
from the same tool while retaining separate locations and distinct `kingfisher diff`
comparison IDs.

```bash
# Combine multiple report files
kingfisher view report1.json report2.jsonl

# Load .json, .jsonl, .ndjson and .sarif reports from a directory
kingfisher view ./reports/
```

#### Report viewer (local and hosted)

The [hosted viewer](https://mongodb.github.io/kingfisher/viewer/) runs in your
browser and processes selected files locally. Drop files onto the page or choose
**Open Report Files**. In the **Reports** sidebar, use **+ Add** to combine more
files or **Clear** to remove the loaded reports. Both the CLI and hosted viewer
accept Kingfisher JSON and JSONL, SARIF 2.1.0, Gitleaks JSON and TruffleHog
JSON or JSONL.

```bash
kingfisher view kingfisher.json kingfisher.sarif gitleaks.json trufflehog.jsonl
```

Reports with findings open in **Overview**. Choose **Active Credentials** to review
verified credentials or **Total Findings** to see the full list. **Coverage**
shows repository fetch and scan outcomes when the report includes audit data.

In **Findings**, press `/` to search rules, paths, repositories, authors or commits.
Use **Group by** to organize results by secret, rule, repository or author. Choose
**Table** for individual rows. Press `j` or `k` to move through filtered findings,
`o` to open one and `Esc` to close it.

Review **Location & Git Context** and **Validation Evidence**. Under **Triage Decision**,
record a status and note for the secret group. To update several groups, check rows
and choose a status under **Mark as**. The viewer saves these decisions in browser storage.
When a report supplies **CLI Remediation Commands**, use **Copy** beside a command,
review it before running it in a terminal and load fresh results afterward.

In **Blast Radius**, choose **Cards** and filter by provider. Expand **Authorization
evidence & probes** to inspect the recorded policies, role paths and API results.
**View Finding** opens the linked finding when available.

![AWS card with observed ListBuckets access and conditional sts:AssumeRole evidence](../assets/screenshots/blast-radius-investigation.jpg)

Switch to **Flow Map** to trace connections from providers through identities to
recorded resources. The map keeps your provider filter. The totals above it cover
all loaded mappings.

![Flow Map filtered to AWS, showing one synthetic identity linked to four resources](../assets/screenshots/blast-radius-map.jpg)

These screenshots use the [synthetic investigation report](../viewer/investigation-demo.json),
which contains no usable credentials. See [risk explanations and collection limits](../features/blast-radius.md#risk-and-coverage).

#### Caveats for imported reports

Kingfisher SARIF can preserve validation status, commands, fingerprints and `access_map`
data. Gitleaks, TruffleHog and generic SARIF reports lack native Kingfisher commands
and access maps. Verified TruffleHog findings appear as **Active**. An unverified
match alone cannot establish whether a credential still works.

When combining reports, the viewer can link an import to a Kingfisher finding by
fingerprint, snippet or source location. Choose **More Filters & Query Builder** →
**Enriched imports** in **Findings** to review these matches. Confirm the location
and credential before using a suggested command. For fresh evidence, scan the
original source with Kingfisher and use `--blast-radius` only when authorized.

### Compare reports

Save two native Kingfisher scans of the same target at different times. Keep the
reports outside the scanned directory. For example, run this before a change and
repeat it afterward with `--output after.json`.

```bash
kingfisher scan ./repo --git-history none --no-validate --redact --no-dedup \
  --format json --output before.json
```

`kingfisher diff` compares saved JSON and JSONL scans offline. It never runs
commands from a report. Successful comparisons exit 0 even when there are changes.

```bash
kingfisher diff before.json after.json
kingfisher diff before.json after.json --format json --output changes.json
kingfisher view changes.json
```

In **Findings**, use the change filter to focus on **New** or **Reintroduced**
findings. Each distinct `findings[].comparison.id` gets its own row, even when
two occurrences share a fingerprint.

Use a saved JSON comparison as the first argument to carry the history forward.
For example, after saving a third scan as `next.json`, compare it with `changes.json`.
Kingfisher keeps resolved findings in the history so it can recognize them if
they reappear.

```bash
kingfisher diff changes.json next.json --format json --output next-changes.json
```

#### Reading a comparison

| Change | Meaning |
| --- | --- |
| New | First observed in this comparison history. `new_rule` flags findings from a rule absent from the previous selected rule list. |
| Known | Seen previously and present again. `newly_active` flags a transition to verified active from a different recorded outcome. |
| Resolved | Absent in a comparable scan with completed coverage. The summary counts newly resolved findings. |
| Reintroduced | Seen again after a comparison recorded its absence. |
| Unconfirmed | Missing, but coverage, filters or rule selection do not establish removal. |

Check `comparison.summary` for counts and `findings[].comparison.change` for each
finding’s change. Per-finding dates refer to report observations.
`resolved_at` retains the last recorded resolution even after reintroduction.
Missing timestamps stay unknown. Absence from a scan does not prove
revocation. Partial or missing repository coverage, changed scan filters, excluded
rules and baseline- or validation-filtered results can all prevent a resolution.
Keep the same checkout paths and scan options. Older reports lack some scope and
rule metadata, and a rule change under an existing ID cannot be inferred.

The comparison ID hashes the source tool, reported repository URL and provider
ID, rule ID, path and [fingerprint](../features/fingerprints.md). Moving a finding or changing
its byte offsets can create a new occurrence. Use `--no-dedup` in both scans when
reviewing every location. Comparisons omit captured values, commands and provider
responses. Treat paths and repository names as sensitive.

### Pipe any text directly into Kingfisher by passing `-`

```bash
cat /path/to/file.py | kingfisher scan -

# Scan stdin and named paths in the same invocation
cat generated.env | kingfisher scan - ./src ./tests
```

Only the `-` placeholder consumes stdin. Redirected stdin does not replace an explicitly named
path, Git URL, organization, bucket, image, or other scan target. If `-` appears more than once,
Kingfisher stages and scans the stdin content once while preserving every other path.

### Direct secret validation with `kingfisher validate`

`kingfisher validate` checks a known value directly, bypassing detection.
Use `-` to read the credential from standard input and keep it out of the
command line. Review the rule and its destinations before sending a value.

> **Note:** Betterleaks built-in rules use the `betterleaks.` namespace and selected Veles rules use
> `veles.`. The prefix is optional for short selectors: `--rule github-pat` is equivalent to
> `--rule betterleaks.github-pat`.

The following options control requests during validation.

- `--validation-rps <RPS>` applies a global rate limit to network validators.
- `--validation-rps-rule <RULE_SELECTOR=RPS>` applies a rule-scoped override and can be repeated.
- `--fallbacks` explicitly enables up to two rule-defined fallback environments for validation
  and revocation. `revoke --fallbacks` validates to select an environment, then runs
  only its revocation action; inactive/inconclusive checks cause no mutation.
  Without the flag, direct `revoke` retains primary-only behavior without validation.
  `scan` and `validate` never revoke automatically, and mutations never fail over.
  See [fallback configuration and revocation](../rules/overview.md#ordered-http-fallback-endpoints).

For `validate`, positional `--arg` values always map to the primary validation's
variables, even with `--fallbacks`. Supply fallback-only inputs by name with `--var`.

Rule selectors use the same prefix behavior as `--rule`: `github=2` targets the `betterleaks.github-*` family.

```bash
# Global limit for all validation requests
kingfisher scan ./repo --validation-rps 5

# Per-rule overrides (prefix match, betterleaks. prefix optional)
kingfisher scan ./repo \
  --validation-rps 10 \
  --validation-rps-rule github=2 \
  --validation-rps-rule pypi=0.5

# Direct validation can use the same limiter options
kingfisher validate --rule github-pat "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" \
  --validation-rps-rule github=1
```

```bash
# Validate a GitHub PAT (using a short Betterleaks selector)
kingfisher validate --rule github-pat "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# Validate from stdin
echo "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" | kingfisher validate --rule github-pat -

# TOON output for LLMs and agent tooling
kingfisher validate --rule github-pat "ghp_..." --format toon

# JSON output for scripting
kingfisher validate --rule github-pat "ghp_..." --format json

# MongoDB connection string
kingfisher validate --rule mongodb-connection-string \
  "mongodb+srv://user:password@cluster.mongodb.net/db"

# PostgreSQL connection
kingfisher validate --rule generic-credential-uri \
  "postgres://admin:password@db.example.com:5432/mydb"

# JWT token
kingfisher validate --rule jwt \
  "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
```

**Supported validators:** Betterleaks validation expressions are imported by default, including HTTP and supported cloud helpers. Kingfisher also uses `CredentialUri` to validate imported HTTPS credential URIs with Basic Auth after an explicit unauthenticated challenge, and to route PostgreSQL, MySQL/MariaDB, MongoDB, and supported JDBC inputs to database validators. Kingfisher custom rules can use HTTP, Grpc, AWS, GCP, MongoDB, MySQL, Postgres, JDBC, CredentialUri, JWT, Azure Storage, Coinbase, raw validators, and local Ethereum validation.

Direct validation exits `0` for an actionable outcome (`verified_active`,
`assumed` or `locally_derived`). Other outcomes and runtime errors return `1`.
Check the outcome before treating a credential as active.

**Passing additional values (`--arg` and `--var`):**

Some validators need more than just the secret. Betterleaks component rules normally supply these values during scans; direct validation can supply them explicitly:

- `--arg VALUE` — Auto-assigns values to template variables (in alphabetical order). Use when you don't know the exact variable name.
- `--var NAME=VALUE` — Explicitly sets a variable. Use when you know the exact name, or to override `--arg`.

```bash
# The AWS access-token validator needs its secret-key component
kingfisher validate --rule aws-access-token \
  --var AWS_SECRET_ACCESS_KEY="secret_key" \
  "AKIAEXAMPLE000000000"
```

Direct validation requires a unique rule selector. Exact IDs take precedence over
prefix matches; an ambiguous selector such as `validate --rule github` lists the
matching IDs and exits before sending requests. Use `--rule betterleaks.github-pat`
(or `--rule github-pat`) for a classic GitHub PAT.

<a id="provider-endpoint-overrides"></a>

**Provider endpoint overrides (`--endpoint` and `--endpoint-config`):**

Rules for providers that can run outside the public SaaS control plane can be pointed at a different instance without editing rule YAML.

- `--endpoint PROVIDER=URL` sets an endpoint for the current command. Repeat it for multiple providers.
- `--endpoint-config FILE` loads a YAML file with reusable endpoint overrides.
- For self-hosted instances on private IPs or `localhost`, combine endpoint overrides with `--allow-internal-ips`.

Supported provider keys for endpoint overrides are:

- `github`
- `gitlab`
- `gitea`
- `jira` (Jira Data Center / self-managed)
- `jira-cloud`
- `confluence`
- `artifactory`

```bash
# Validate a GitHub Enterprise token against a self-hosted instance
kingfisher validate --rule github-pat \
  --endpoint github=https://ghe.corp.example.com \
  "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# A Kingfisher custom GitLab rule can use the same endpoint override
kingfisher revoke --rules-path ./custom-rules.yml --rule custom.gitlab.pat \
  --endpoint gitlab=https://gitlab.corp.example.com \
  "glpat-xxxxxxxxxxxxxxxxxxxx"

# Scan with an internal Artifactory validator target
kingfisher scan ./repo \
  --endpoint artifactory=http://localhost:8071 \
  --allow-internal-ips
```

Example endpoint config file:

```yaml
endpoints:
  github: https://ghe.corp.example.com
  gitlab: https://gitlab.corp.example.com
  gitea: https://gitea.corp.example.com
  jira: https://jira.corp.example.com
  confluence: https://wiki.corp.example.com
  artifactory: http://localhost:8071
```

```bash
kingfisher scan ./repo --endpoint-config ./kingfisher-endpoints.yml --allow-internal-ips
```

For scans, repeat `--rule` and `--exclude-rule` as needed:

```bash
kingfisher scan ./repo \
  --rule betterleaks.github-pat \
  --rule betterleaks.github-fine-grained-pat \
  --exclude-rule betterleaks.openai-api-key
```

You can also use family prefixes on the CLI:

```bash
kingfisher scan ./repo --rule betterleaks.github --exclude-rule betterleaks.openai
```

The same selectors also work in `kingfisher.yaml` under `rules.enabled` and
`rules.disabled`:

```yaml
rules:
  enabled:
    - betterleaks.github-pat
    - betterleaks.github-fine-grained-pat
  disabled:
    - betterleaks.openai-api-key
```

Use a prefix like `betterleaks.github` if you want to include or exclude an
entire family instead of single rules. Wildcards like `betterleaks.g*` are not
supported.

Suggested validation, revocation, and blast-radius commands in reports use POSIX shell quoting.
Adapt their quoting before pasting into PowerShell or cmd.exe.

### Direct secret revocation with `kingfisher revoke`

Use `kingfisher revoke` to invoke either a mapped Betterleaks revocation capability or a Kingfisher
custom rule's `revocation` configuration without scanning files. Kingfisher's importer
supports Betterleaks 2.x `revoke` expressions, with reviewed capability-overlay actions
taking precedence for mapped detector IDs. HTTP actions use the same Liquid templating
and response matchers as Kingfisher YAML `validation`. Provider inputs and credential-family
limits are listed in the [revocation guide](../features/revocation.md).

Review the target and coordinate with the workload owner before revoking.
A successful [GitHub credentials report](../features/revocation.md) can mean
the provider accepted the request. Verify that the old credential stops working.

HTTP revocation defaults to `--retries 0`; an explicit retry count applies only to HTTP 429
responses. Timeouts, transport errors and server failures may follow an applied mutation,
so they are reported as unknown without retries. AWS IAM mutations retry only definitive
throttling responses, with at most three attempts. A failing HTTP rule retains the outcomes
of earlier rules and processing continues for the remaining selected rules.

```bash
# Read one GitHub PAT from standard input
kingfisher revoke --rule github-pat -

# A custom rule with a revocation action
kingfisher revoke --rules-path ./custom-rules.yml \
  --rule custom.provider.token --format json -
```

For AWS, supply the secret access key on standard input and the access key
ID with `--var AKID=...`. See the [AWS instructions](../features/revocation.md#aws-access-keys)
for the responder credentials and region.

**Exit codes:** Returns `0` if any matching rule reports a successful revocation, `1` if all are failures or an error occurred.

JSON and TOON output include `revocation_status`; use it to distinguish confirmed failure from
an unknown AWS mutation outcome. See [revocation providers](../features/revocation.md#aws-access-keys)
for responder credentials, regions, and AWS action selection.

**Passing additional values (`--arg` and `--var`):** Works the same as `kingfisher validate` when a revocation request requires extra variables.

### Offline text and log-stream redaction with `kingfisher redact`

Use `kingfisher redact` to replace detected secrets in UTF-8 files or live log streams
while keeping the rest of each line. It works offline, streams line by line by default
for both standard input and files, defaults to `--confidence low` and writes to stdout
unless you specify `--output`. The separate `kingfisher scan --redact` option hides
values in a scan report and leaves the input untouched.

#### Stream live application logs

Pipe an application's output through Kingfisher before forwarding it to a log collector.
In Bash, `2>&1` includes the application's stderr in the stream. Without it, error messages
bypass redaction. Replace `./my-app` with your command.

```bash
set -o pipefail
./my-app 2>&1 | kingfisher redact --resilient
```

`kingfisher redact` defaults to `--stream` for both standard input and files. Kingfisher
batches complete lines during bursts and flushes them before waiting for more input, even
if the next line is incomplete. It tracks PEM private keys across lines. Use a log
follower to keep reading new entries after a log rotates. These examples leave the source
logs unchanged.

```bash
# Start with the next line appended to the file (macOS and Linux)
tail -n 0 -F ./app.log | kingfisher redact --resilient

# Follow a Kubernetes deployment
kubectl logs deploy/api -f | kingfisher redact --resilient
```

`--resilient` tolerates malformed input and splits oversized lines into overlapping
windows. This can miss matches at window boundaries. For a pipeline that should stop on
bad input, omit `--resilient`. Lines already written to stdout cannot be recalled.

#### Redact a saved log

Files stream line by line by default across bounded parallel worker threads, so logs
of any size work directly without extra flags while preserving exact input order. Add
`{n}` to the replacement to recognize repeated values without printing them. The first
distinct value becomes `[SECRET:1]`, the next becomes `[SECRET:2]`, and so on.

```bash
kingfisher redact app.log --replacement '[SECRET:{n}]' \
  --output app.redacted.log --stats

# Pin concurrency explicitly (0 = auto up to 16 workers, 1 = single-threaded)
kingfisher redact app.log --jobs 4 --output app.redacted.log --stats
```

`--output` creates a new file and refuses to overwrite an existing path. `--stats` writes
counts to stderr when redaction finishes. Review the result before sharing it.

`redact` checks files even in directories such as `node_modules` that a repository
scan may skip. Each enabled rule's path restrictions and finding filters still apply.
Standard input has no filename for path-specific rules.

#### Match secrets across lines with `--whole`

Multiline PEM private keys are protected automatically in the default streaming mode.
When you need other patterns to match across lines—such as a Kubernetes Secret manifest
or pretty-printed YAML/JSON where keys and values sit on separate lines—pass `--whole`
explicitly (subject to the 32 MiB record limit):

```bash
kingfisher redact --whole k8s-secret.yaml --output k8s-secret.redacted.yaml --stats
```

#### Select redaction rules

Keep all rules enabled for general logs. If a rule causes false positives, exclude its ID
with `--exclude-rule`. To protect only selected formats, repeat `--rule`. Both flags accept
IDs and families. A family matches at a dot or hyphen boundary, so `betterleaks.github`
includes `betterleaks.github-pat`. Wildcards are unsupported.

```bash
kingfisher rules list --format json --no-update-check

# Omit one detector from the default selection
kingfisher redact app.log --exclude-rule betterleaks.generic-api-key

# Restrict detection to GitHub credentials and PEM private keys
kingfisher redact app.log --rule betterleaks.github --rule betterleaks.private-key
```

Exclusions take precedence. Other rules and their required helpers can still match the
same value. **Narrowing coverage can leave secrets in the output.** In particular, keep
`betterleaks.private-key` enabled to protect multiline PEM blocks. Check your selection
on synthetic examples before using it in a pipeline. Unknown selectors and selections
without a content rule stop the command.

To reuse a rule selection or redaction defaults across runs, pass
`kingfisher redact --config logs.yaml app.log`. See the
[redaction configuration example](../usage/configuration.md#offline-redaction).

#### Replace a rotated log in place

Kingfisher has no `--in-place` flag. On macOS or Linux, use a same-directory rename after
a successful run. Choose a closed, uncompressed regular file in a directory you control.
Make sure the application has switched to its new log first. An open writer can keep
writing to the old file even after the rename.

```bash
log=./app.log.1
kingfisher redact "$log" --output "$log.redacted" --stats &&
  mv -f "$log.redacted" "$log"
```

The `&&` keeps the original in place if redaction fails or the output already exists.
**Never use `kingfisher redact "$log" > "$log"`.** The shell truncates the file before
Kingfisher reads it.

The replacement is a new file owned by the user running the command, created with mode
`0600` on Unix. It does not inherit the original file's permissions or ACLs. If a collector
needs different access, set it on the new file before renaming it. Other hard links,
backups and previously shipped copies still contain the original data.

#### Choose record and error handling

Kingfisher limits how much input it buffers for matching. By default, it stops if
a record exceeds **32 MiB**, contains invalid UTF-8 or includes a NUL byte.
Use `--max-record-bytes` to lower the limit.

- **`--stream` (default for both stdin and files)** treats each line as one record,
  including its line ending, while still tracking multiline PEM private keys across
  lines. The input can be any length; only individual lines are subject to the 32 MiB
  limit. Pass `--stream` explicitly to override `redact.mode: whole` from `--config`.
- **`--whole`** buffers the entire input as one record (up to the 32 MiB limit) so
  multiline patterns beyond PEM keys can span lines. Kingfisher never silently falls
  back to line matching when a `--whole` input exceeds the record limit.
- **`--resilient`** processes oversized records in overlapping windows. Matches that
  span windows can be missed.
  Windows overlap by up to 4 KiB or the record limit, whichever is smaller. An unclosed
  PEM block resets after `--max-pem-lines` (default 256 in this mode).
- **`-j` / `--jobs`** sets the worker thread count for `--stream` (`0` = auto, up to 16
  workers; `1` = single-threaded). Parallel streaming preserves exact input order,
  numbered `{n}` assignments, PEM state, and immediate live-pipe flushing.
- Numbering is local to one run. In resilient mode, reaching `--max-numbered-secrets`
  evicts the oldest entry. A later occurrence can then receive a different number.

### Limit maximum file size scanned (`--max-file-size`)

By default, Kingfisher skips files and Git history blobs larger than **256 MB**. You can raise or lower this cap per run with `--max-file-size`, which takes a value in **megabytes**. Use `--max-file-size 0` for unlimited file size, or `--no-limits` to lift content-size, depth, and count limits while retaining timeouts.

Since 2.14.0, disabling scan operation deadlines requires `--no-timeouts` explicitly.
Combine it with `--no-limits` to opt out of both policies; stalled operations can
then wait indefinitely. See [unlimited scans](../usage/advanced.md#unlimited-scans) for the
scope and retained safeguards.

```bash
# Scan files up to 500 mb in size
kingfisher scan /some/file --max-file-size 500
```

### Scan only files modified after a timestamp (`--modified-after`)

Use `--modified-after <TIMESTAMP>` with `--git-history none` to scan only local files whose
modification time (`mtime`) is strictly after `<TIMESTAMP>`. Kingfisher checks filesystem metadata
before opening or reading each file, avoiding unnecessary I/O and endpoint-security (EDR)
file-open overhead on large repositories, agent worktrees, and incremental local scans.

Accepted timestamp formats:

- RFC 3339 / ISO 8601 with timezone offset (for example `2026-04-01T12:00:00Z`, `2026-04-01T08:00:00-04:00`, or `2026-04-01T08:00:00-0400`)
- ISO 8601 date-only (`YYYY-MM-DD`, interpreted as `00:00:00Z` UTC) or naive datetime (`YYYY-MM-DDTHH:MM:SS`, interpreted as UTC)
- Non-negative Unix epoch seconds (for example `1775044800` or `1775044800.5`)

```bash
# Scan only files modified after a UTC timestamp
kingfisher scan ./repo --git-history none --modified-after 2026-04-01T12:00:00Z

# Scan files modified after an ISO 8601 date (UTC midnight) or timezone-offset timestamp
kingfisher scan ./repo --git-history none --modified-after 2026-04-01
kingfisher scan ./repo --git-history none --modified-after 2026-04-01T08:00:00-04:00

# Scan an agent worktree for files touched since task start (TOON output)
TASK_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
# ... run task ...
kingfisher scan ./worktree --git-history none --modified-after "$TASK_START" --format toon

# Filter using Unix epoch seconds, or preview the normalized UTC cutoff first
kingfisher scan ./repo --git-history none --modified-after 1775044800
kingfisher scan ./repo --git-history none --modified-after 1775044800 --preview
```

`--modified-after` applies only to local filesystem scans (and `--pre-commit-files`). It cannot
be combined with Git history scanning (`--git-history full`), Git ref/diff options (`--staged`,
`--since-commit`, `--since-hours`, `--branch`, `--branch-root`, `--branch-root-commit`), stdin
(`-`), or remote sources. See [Scan only recently modified local files](../usage/advanced.md#scan-only-recently-modified-local-files)
for semantics and comparisons with `--since-hours`.

### Scan using a rule _family_ with one flag

_(prefix matching: `--rule betterleaks.aws` loads the Betterleaks AWS family)_

```bash
# Only apply Betterleaks AWS-related rules
kingfisher scan /path/to/repo --rule betterleaks.aws
```

### Display rule performance statistics

```bash
kingfisher scan /path/to/repo --rule-stats
```

### Scan while ignoring likely test files

`--exclude` skips any file or directory whose path matches this glob pattern (repeatable, uses gitignore-style syntax, case sensitive). In full-history Git scans, blobs that appear only under excluded paths are pruned before pack decompression so exclusions also speed up large repositories.

Pass `--exclude-tests` to add the built-in preset covering common test, specification, and fixture directories (`test/`, `tests/`, `__tests__/`, `spec/`, `specs/`, `jstests/`, `testdata/`, `fixtures/`, `src/unit/`) and language-conventional test source files (`*_test.go`, `*_spec.rb`, `**/test_*.py`, `*_test.py`, `*.test.{js,ts,jsx,tsx}`, `*.spec.{js,ts,jsx,tsx}`, `*Test.java`, `*Tests.java`, `*UnitTests.java`, `*IntTests.java`).

Pass `--exclude-vendor` to add the built-in preset covering common dependency directories (`node_modules/`, `vendor/`, `third_party/`, `Pods/`, virtualenvs), package lockfiles (`package-lock.json`, `yarn.lock`, `Cargo.lock`, `go.sum`, etc.), and static images/fonts. Pass `--ignore-expired-certs` to ignore private-key findings whose paired inline X.509 certificate in the same blob is already expired. Default scans remain exhaustive when none of these flags are set.

```bash
# Scan source while skipping common test/fixture paths and expired cert bundles
kingfisher scan ./my-project --exclude-tests --ignore-expired-certs

# Or pass custom --exclude patterns directly
kingfisher scan ./my-project \
  --exclude='[Tt]est' \
  --exclude='spec' \
  --exclude='[Ff]ixture' \
  --exclude='example' \
  --exclude='sample'
```

### Exclude specific paths

```bash
# Skip all Python files and any directory named tests
kingfisher scan ./my-project \
  --exclude '*.py' \
  --exclude '[Tt]ests'
```

### Project configuration file (`kingfisher.yaml`)

Generate scan settings once, inspect the effective selection and then scan.
`--out` writes the config file. `--output` specifies the future report.

```bash
kingfisher config init --confidence high --redact --exclude vendor/ \
  --exclude '**/node_modules/**' --format sarif --output ./kingfisher.sarif \
  --out kingfisher.yaml
kingfisher scan . --config ./kingfisher.yaml --preview
kingfisher scan . --config ./kingfisher.yaml
```

Pass `--config` explicitly. Command-line scalar flags override config values,
while lists are combined. See [project configuration](../usage/configuration.md) for supported fields.

### Scan changes in CI pipelines

Choose a time window for a scheduled scan or a commit range for a pull request.
See [exit codes](#exit-codes) when deciding whether to fail a job.

#### Changes in the last N hours

Use `--since-hours <HOURS>` to scan recent Git changes without choosing a baseline commit. `HOURS` must be a positive whole number. With no `--branch`, Kingfisher walks all locally available refs (local branches, remote-tracking branches, and tags) plus HEAD:

```bash
# Clone once with all branches and complete history; no checkout is needed.
git clone --no-checkout --no-single-branch "$REPO_URL" ./repo

# Scan commits from the last 24 hours across all available refs.
kingfisher scan ./repo --since-hours 24 --git-history full --format json

# Restrict the same window to one branch.
kingfisher scan ./repo --since-hours 24 --branch origin/main --format json
```

`--git-history full` is the default, so it may be omitted. `--since-commit` is not needed.

For example, assuming the following committer timestamps:

```text
                  scan start minus 24h        scan start
                            |                     |
      A---B-----------------|---C---D              |  main (HEAD)
           \                |                     |
            E---------------|---F---G              |  origin/feature
                            |                     |
         older commits      |   selected window   |
```

The first scan includes changes in **C, D, F, and G**. It excludes **A, B, and E** as scan candidates. Adding `--branch main` includes only **C and D**. A secret added in C and removed in D is still detectable because each selected commit is inspected, not just the final branch tree.

Time-window semantics:

- Kingfisher fixes one inclusive window at scan start, from that instant minus `HOURS` through scan start, at Unix-second precision. Every repository in the same invocation uses the same window, even if cloning or scanning takes time. Commits dated after scan start are excluded.
- Selection uses the **committer timestamp**, not the author timestamp, push/fetch time, or file modification time. Rebasing and cherry-picking can change committer dates. This option cannot reconstruct when a server received a push.
- Commit dates need not follow ancestry order. Kingfisher continues traversing older commits to find qualifying ancestors; a time window reduces scanned file content but does not necessarily reduce graph traversal. The repository timeout still applies.
- Each selected commit is compared with its first parent, even if that parent predates the window. Kingfisher scans the complete added or modified file versions, not only added lines. An older secret in a file modified during the window can therefore be reported. Deleted files and removed content are not scanned from the parent tree; a removed secret is detectable only if an added or modified file version containing it belongs to a selected commit. Unchanged files and uncommitted working-tree changes are excluded.
- Only locally available history can be scanned. A shallow clone may omit qualifying commits or parent trees. When a selected shallow boundary has no usable parent history, Kingfisher scans its full tree, which may include older content. Prefer complete history for accurate parent comparisons; `git clone --shallow-since` is not equivalent to this scan filter.

`--since-hours` requires full Git history mode and cannot be combined with `--since-commit`, `--staged`, `--branch-root`, or `--branch-root-commit`. It filters Git commit content, not repository-host artifacts or other non-Git inputs. GitHub public-event scanning uses its separate `--event-lookback-hours` option and cannot be combined with `--since-hours`.

Audit output identifies this scope as `commit_time_range` and records the inclusive window in `since_timestamp` and `until_timestamp` (Unix seconds). All-ref scans use `(all refs and HEAD)` as `tip_ref`; an explicit branch records its resolved tip.

#### Commit ranges

With the default `--git-history full`, `--since-commit <baseline>` scans changes in every commit reachable from all locally available refs (including local branches, remote-tracking branches, and tags) plus `HEAD`, excluding the baseline ref and all its ancestors. Add `--branch <ref>` to restrict the walk to one tip (`baseline..tip`); explicit `--branch HEAD` retains HEAD-only scanning. This includes merged history and secrets added and removed before a tip. With `--git-history none`, Kingfisher instead scans the net tree diff from the baseline to `--branch` (default `HEAD`).

For example, after cloning all branches, scan their available history with:

```bash
kingfisher scan ./repo --since-commit "$BASE_COMMIT" --git-history full --format json
```

Only refs and history present in the local clone can be scanned. Shallow boundaries limit traversal; a boundary commit whose parent is unavailable is scanned as a full tree. The baseline must resolve locally. `--since-commit` is an ancestry boundary, not a time filter: divergent branches may include older commits outside the baseline’s ancestry.

Use `--branch-root-commit` alongside `--branch` when you need to include a specific commit (and everything after it) in a diff-focused scan without re-examining earlier history. Provide the branch tip (or other comparison ref) via `--branch`, and pass the commit or merge-base you want to include with `--branch-root-commit`. If you omit `--branch-root-commit`, you can still enable `--branch-root` to fall back to treating the `--branch` ref itself as the inclusive root for backwards compatibility. This is especially useful in long-lived branches where you want to resume scanning from a previous review point or from the commit where a hotfix forked.

> **How is this different from `--since-commit`?**   
> `--since-commit` excludes the baseline commit and its ancestors, and by default inspects each subsequent commit’s changes. `--branch-root-commit` instead computes a net tree diff from the parent of the supplied commit to the tip, including the supplied commit’s changes but potentially missing secrets removed before the tip. Use `--since-commit <baseline>` to audit a commit range, or add `--git-history none` when only the final delta is wanted.

```bash
kingfisher scan . \
  --since-commit origin/main \
  --branch "$CI_BRANCH"
```

Another example:

```bash
cd /tmp
git clone https://github.com/micksmix/SecretsTest.git

cd /tmp/SecretsTest
git checkout feature-1
#
# scan diff between main and feature-1 branch
kingfisher scan /tmp/SecretsTest --branch feature-1 \
  --since-commit=$(git -C /tmp/SecretsTest merge-base main feature-1)
#
# scan only the snapshot of a specific commit
kingfisher scan /tmp/SecretsTest \
  --branch baba6ccb453963d3f6136d1ace843e48d7007c3f --git-history none
#
# scan feature-1 starting at a specific commit (inclusive)
kingfisher scan /tmp/SecretsTest --branch feature-1 \
  --branch-root-commit baba6ccb453963d3f6136d1ace843e48d7007c3f
#
# scan feature-1 starting from the commit where the branch diverged from main
kingfisher scan /tmp/SecretsTest --branch feature-1 \
  --branch-root-commit $(git -C /tmp/SecretsTest merge-base main feature-1)
#
# scan from a hotfix commit that should be re-checked before merging
HOTFIX_COMMIT=$(git -C /tmp/SecretsTest rev-parse hotfix~1)
kingfisher scan /tmp/SecretsTest --branch hotfix \
  --branch-root-commit "$HOTFIX_COMMIT"
```

When the branch under test is already checked out, `--branch HEAD` or omitting `--branch` entirely is sufficient. Kingfisher exits with `200` when any findings are discovered and `205` when validated secrets are present, allowing CI jobs to fail automatically if new credentials slip in.

> **Tip:** You can point Kingfisher at a local working tree and scan another branch or commit without changing checkouts. The CLI now resolves repositories from their worktree roots, so commands like the following work without needing to pass the `.git` directory explicitly:

```bash
kingfisher scan /path/to/local/repo --branch <ref>
kingfisher scan C:\\src\\repo --branch <commit-hash>
```

The same diff-focused workflow works when cloning repositories on the fly by passing a Git URL directly to `scan`. Kingfisher automatically tries remote-tracking names like `origin/main` and `origin/feature-1`, so you can target the branches involved in a pull request without performing a local checkout first.

```bash
kingfisher scan https://github.com/org/repo.git \
  --since-commit main \
  --branch development
```

When no explicit diff options (`--branch-root`, `--branch-root-commit`, or `--staged`) are supplied, `--branch` scans all history reachable from the requested ref, including merged branches. This is the default `--git-history full` behavior and finds secrets deleted in later commits without scanning unrelated branches or checking out the selected ref. Use `--since-commit <ref>` to exclude that ref and its ancestors from the history scan. Use `--git-history none` to scan only the selected ref’s snapshot, or the net diff when paired with `--since-commit`. Full-history enumeration takes more time and buffers blob metadata before scanning; the revision walk and commit diffs share one `--git-repo-timeout` budget. Increase that timeout for large histories when needed.

```bash
# Scan a branch from an existing checkout
kingfisher scan ~/tmp/repo --branch feature-123

# Or scan a branch when cloning on the fly
kingfisher scan https://github.com/org/repo.git \
  --branch origin/feature-123
```

In CI systems that expose the base and head commits explicitly, you can pass those SHAs directly while scanning a Git URL:

```bash
kingfisher scan https://github.com/org/repo.git \
  --since-commit "$BASE_COMMIT" \
  --branch "$PR_HEAD_COMMIT"
```

If you want to know which files are being skipped, enable verbose debugging (-v) when scanning, which will report any files being skipped by the baseline file (or via --exclude):

```bash
# Skip all Python files and any directory named tests, and report to stderr any skipped files
kingfisher scan ./my-project \
  --exclude '*.py' \
  --exclude tests \
  -v
```

---

## Scanning Platform-Specific Targets

Use `kingfisher scan <provider>`. The [integration guide](../usage/integrations.md) covers
authentication and provider options. The following storage examples disable live
credential validation. Kingfisher still contacts the selected storage service.

## AWS S3

### Focus a scan and reuse downloaded objects

Scan files ending in `.env` under `configs/` and save progress for the next run.

```bash
kingfisher scan s3 shared-bucket --profile security \
  --path-prefix configs/ --file-extension env --object-cache-dir ./s3-state \
  --no-validate --redact --format toon
```

The cache contains downloaded data. Protect it like the source bucket. See
[S3 credentials, filtering and cache behavior](../usage/integrations.md#aws-s3) before
changing the selection or reusing the cache.

## Google Cloud Storage

Scan a prefix using Application Default Credentials or anonymous access for a
public bucket. See [Google Cloud Storage](../usage/integrations.md#google-cloud-storage)
for service accounts and caching.

```bash
kingfisher scan gcs bucket-name --prefix configs/ --no-validate --redact --format toon
```

## Azure Blob Storage

Pass a container URL without a query string. For a private container, set
[Azure Blob credentials](../usage/integrations.md#azure-blob-storage) in the environment.

```bash
kingfisher scan azure-blob https://myaccount.blob.core.windows.net/my-container \
  --path-prefix configs/ --no-validate --redact --format toon
```

## Docker Images

To scan an archive created by `docker save` without contacting a daemon or
registry, pass `--archive`. See [Docker](../usage/integrations.md#docker) for image
references, registry credentials, Podman and export limits.

```bash
kingfisher scan docker --archive image.tar --no-validate --no-update-check --redact --format toon
```

## GitHub

GitHub API reads during discovery and repository-artifact fetching retry HTTP
`5xx`, `429`, and rate-limited `403` responses automatically. Each request allows
up to three retries and, by default, two minutes of total retry waiting.
Set `KF_GITHUB_MAX_RETRY_WAIT_SECS` to a non-negative integer number of seconds
to change this per-request wait budget. For example, allow enough time for an
hourly quota reset:

```bash
KF_GITHUB_MAX_RETRY_WAIT_SECS=3900 kingfisher scan github --user alice --include-gists
```

The budget counts time spent waiting between attempts, excluding request time,
and starts afresh for each API request. `0` disables positive-delay waiting;
immediate retries are still limited to three. Invalid values are rejected.
Kingfisher honors `Retry-After` and exhausted-quota `X-RateLimit-Reset` headers;
a cooldown beyond the remaining wait budget is reported immediately rather than
shortened. Without a cooldown header, server errors use exponential backoff with
jitter, and rate limits wait at least one minute. Authentication and permission
errors are not retried.

Each read attempt reuses the shared GitHub App token cache and coordinates a
refresh only near expiry, including after quota waits. Concurrent API and clone
workers share that refresh. App installation-token exchanges retain their separate
two-minute wait budget, including on clone workers.
Externally supplied tokens in `KF_GITHUB_TOKEN` must remain valid for the scan;
Kingfisher cannot renew them.

### Scan a GitHub organization

By default `scan github` selects source repositories. Add `--repo-type all`
to include forks. Put Git options such as `--git-history`, `--git-clone-dir`
and `--repo-artifacts` before the provider name.

```bash
kingfisher scan --git-history none github --organization my-org --repo-type all --preview
kingfisher scan github --organization my-org
kingfisher scan github --organization my-org --repo-clone-limit 500
```

Public repositories can be scanned anonymously. For private repositories and
higher API limits, set `KF_GITHUB_TOKEN` to a personal access token or an
already-minted GitHub App installation token.

For long-running organization scans, configure a GitHub App instead:

```bash
export KF_GITHUB_APP_ID="123456"
export KF_GITHUB_APP_INSTALLATION_ID="789012"
export KF_GITHUB_APP_PRIVATE_KEY_PATH='~/.config/kingfisher/app.pem'

kingfisher scan github --organization my-org
```

The App installation needs read access to repository contents. Kingfisher caches
installation tokens in memory and shares them across API and clone workers. Before
a clone or update, workers reuse the token or coordinate a single refresh within
one minute of expiry. Token exchanges retry transient errors and rate limits with
bounded backoff; failed refreshes share a cooldown to avoid request bursts.
Set the private key directly in
`KF_GITHUB_APP_PRIVATE_KEY` when a secret manager supplies PEM content instead
of a file. Set only one of the private-key variables.

`KF_GITHUB_APP_PRIVATE_KEY_PATH` performs a lexical, single-pass expansion of
the current user's leading `~/` or `~\` and environment variables written as
`$NAME`, `${NAME}`, or `%NAME%`, where `NAME` uses letters, digits, and
underscores. This supports Unix paths such as
`$HOME/.config/kingfisher/app.pem` and Windows paths such as
`%USERPROFILE%\AppData\Local\kingfisher\app.pem`. Undefined or empty variables
are rejected. The expansion never invokes a shell, performs command
substitution, or recursively expands variable values. Use `$$` for a literal
`$` and `%%` for a literal `%`.

All three App values are required. A complete App configuration takes
precedence over `KF_GITHUB_TOKEN`; an incomplete configuration is rejected.

### Scan many GitHub users

```bash
kingfisher scan github --user-file github-users.txt --user additional-user --format json
```

Use one username per line. Blank lines and lines beginning with `#` are ignored;
a leading `@` is accepted. Users from the file and repeated `--user` flags are
combined and deduplicated without regard to case. `--user-file` also works with
`--include-gists` and `--list-only`. For example, `github-users.txt` can contain:

```text
# Engineering users
alice
@bob
```

An empty or comment-only file needs another source such as `--user` or `--org`.

GitHub user and organization scans start cloning and scanning as repository
pages arrive, while discovery continues. Bounded queues keep cloning from
running too far ahead of scanning. `--repo-clone-limit` selects the first unique
repositories discovered, after exclusions; listing output remains sorted.

### Monitor public GitHub events for users

Use `--public-events` to scan recent public activity for one or more GitHub users. Repeat `--user` for multiple actors, or pass `--user-file` with one username per line. Blank lines and lines beginning with `#` are ignored, and a leading `@` is accepted.

For `PushEvent`, Kingfisher scans each commit SHA in the event. For branch creation events, it scans the created branch. For repository creation events, it scans the whole repository. Set `KF_GITHUB_TOKEN` when possible to raise API rate limits.

```bash
# Monitor two users for public events from the last 12 hours
kingfisher scan github --public-events \
  --user alice \
  --user bob \
  --event-lookback-hours 12

# Monitor a file of users
cat > github-users.txt <<'EOF'
alice
bob
# team aliases are fine as comments
@charlie
EOF

KF_GITHUB_TOKEN="ghp_…" kingfisher scan github --public-events \
  --user-file github-users.txt \
  --event-lookback-hours 24 \
  --repo-clone-limit 200 \
  --github-exclude 'alice/*-archive'
```

### Include a GitHub user's gists

Use `--user` or `--user-file` with `--include-gists` to scan public gists with
full Git history by default. Gists also appear in `--list-only` output and count
toward `--repo-clone-limit`.

```bash
kingfisher scan github --user alice --include-gists --format json
kingfisher scan github --user alice --include-gists --list-only
```

`--include-gists` conflicts with `--public-events`. Repository type and exclusion
filters leave gists unchanged.

### Skip specific GitHub repositories during enumeration

Repeat `--github-exclude` for every repository you want to ignore when scanning users or organizations. You can provide exact repositories like `OWNER/REPO` or gitignore-style glob patterns such as `owner/*-archive` (matching is case-insensitive).

```bash
kingfisher scan github --organization my-org \
  --github-exclude my-org/huge-repo \
  --github-exclude 'my-org/*-archive'
```

### Scan remote GitHub repository

Pass a repository URL as a positional target. HTTPS clones default to
`--git-clone bare`. Remote scans have no local working tree, so they cannot
see uncommitted changes. To compare the same committed snapshot locally and
remotely, pass `--git-history none --branch <commit>` with the same commit ID.

- `--include-contributors` expands the scope to contributors’ public repositories.
  Use only when authorized. Forks are excluded by default. Limit the number
  of clones with `--repo-clone-limit`.
- `--repo-artifacts` also fetches issues, pull requests, wikis and public owner
  gists. These API requests count against rate limits.
- `--git-clone-dir` sets the directory for clones and `--keep-clones` retains them.

```bash
# Scan the repository only
kingfisher scan https://github.com/org/repo.git

# Scan the repository plus contributor repos, but cap the crawl
kingfisher scan https://github.com/org/repo.git \
  --include-contributors \
  --repo-clone-limit 250

# Keep clones for later manual inspection
kingfisher scan https://github.com/org/repo.git \
  --git-clone-dir ./kingfisher-clones \
  --keep-clones

# Include issues, wiki, and owner gists
kingfisher scan https://github.com/org/repo.git --repo-artifacts

# Private repositories or artifacts
KF_GITHUB_TOKEN="ghp_…" kingfisher scan https://github.com/org/private_repo.git --repo-artifacts
```

### Scan a GitHub Enterprise / self-hosted GitHub instance

For GitHub Enterprise Server (GHES) or any self-hosted GitHub install, you
need two flags:

- `--api-url <URL>` on `scan github` points the **enumeration / clone** flow at the
  custom API root (typically `https://ghe.example.com/api/v3/`).
- `--endpoint github=<URL>` — points the **token validation / revocation**
  flow at the same instance, so any GitHub PATs Kingfisher discovers in the
  scanned source are checked against your GHE rather than `api.github.com`.

```bash
# 1. Scan every org repo on GHE and validate discovered tokens against the same instance
KF_GITHUB_TOKEN="ghp_…" kingfisher scan github \
  --organization my-org \
  --api-url https://ghe.corp.example.com/api/v3/ \
  --endpoint github=https://ghe.corp.example.com

# 2. Scan a single GHE repo by URL (positional target)
KF_GITHUB_TOKEN="ghp_…" kingfisher scan https://ghe.corp.example.com/org/repo.git \
  --endpoint github=https://ghe.corp.example.com

# 3. Scan ALL orgs on a GHE instance (requires non-default --api-url)
KF_GITHUB_TOKEN="ghp_…" kingfisher scan github \
  --all-organizations \
  --api-url https://ghe.corp.example.com/api/v3/ \
  --endpoint github=https://ghe.corp.example.com

# 4. Allow internal destinations only for GitHub rules
KF_GITHUB_TOKEN="ghp_…" kingfisher scan github \
  --organization my-org \
  --api-url https://ghe.internal/api/v3/ \
  --endpoint github=https://ghe.internal \
  --enable-internal-ips-for 'betterleaks.github-*'

# 5. Validate a single PAT against GHE without scanning anything
kingfisher validate --rule github-pat \
  --endpoint github=https://ghe.corp.example.com \
  "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# 6. Revoke through a Kingfisher custom rule that defines revocation
kingfisher revoke --rules-path ./custom-rules.yml --rule custom.github.pat \
  --endpoint github=https://ghe.corp.example.com \
  "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

> **Why two URLs?** `--api-url` is the GHE *cloning* root that
> Kingfisher walks to enumerate orgs, repos, and contributors.
> `--endpoint github=…` is the *validator* root used to live-check
> discovered tokens. They are usually the same host, but they're separate
> flags because some deployments front-load auth (an SSO portal for repo
> access vs. a direct API endpoint for token validation).

> **Token scoping.** The native Git transport sends `KF_GITHUB_TOKEN` and
> freshly minted GitHub App installation tokens only to trusted HTTPS
> authorities: `github.com` and the GHE host(s) you name in
> `--github-api-url` / `--endpoint github=…`. No Git credential helper is invoked.
> An untrusted clone target — or a plaintext `http://` remote — never
> receives a token. The same scoping applies to the GitLab, Gitea, Azure,
> and Hugging Face clone tokens and their corresponding API-URL flags.
> These tokens authenticate HTTPS, not SSH; SSH targets use OpenSSH keys or an agent.

---

## GitLab

### Scan GitLab group (requires `KF_GITLAB_TOKEN`)

```bash
kingfisher scan gitlab --group my-group
# include repositories from all nested subgroups
kingfisher scan gitlab --group my-group --include-subgroups
kingfisher scan gitlab --group my-group --repo-clone-limit 500
```

### Scan GitLab user

```bash
kingfisher scan gitlab --user johndoe
```

### Scan many GitLab users

```bash
kingfisher scan gitlab --user-file gitlab-users.txt --user additional-user --format json
```

The file uses the same format and deduplication as GitHub user files, including
support for GitLab usernames containing dots or underscores. An empty file needs
another source such as `--user` or `--group`. It also works with
`--include-snippets` and `--list-only`. GitLab user and group scans clone and scan
repositories as project pages arrive, including on self-hosted instances.
`--repo-clone-limit` selects the first unique repositories discovered after
exclusions, including snippets.

### Include GitLab snippets and their history

Use `--include-snippets` with a user or group to scan accessible personal
snippets for selected users and project snippets for selected projects. Snippets
are cloned and scanned with full Git history by default, and are included in
`--list-only` output. Snippets count toward `--repo-clone-limit`.

```bash
kingfisher scan gitlab --user alice --include-snippets --format json
kingfisher scan gitlab --group my-group --include-subgroups --include-snippets
kingfisher scan gitlab --user alice --include-snippets --list-only
```

GitLab uses the configured instance's GraphQL API. `KF_GITLAB_TOKEN` enables
enumeration of private snippets visible to that token. Project exclusions also
exclude that project's snippets; repository type filters do not filter snippets.

### Skip specific GitLab projects during enumeration

Repeat `--gitlab-exclude` for every project path you want to ignore when scanning users or groups. Specify project paths as `group/project` (case-insensitive) or use gitignore-style glob patterns like `group/**/archive-*` to drop families of projects across nested subgroups.

```bash
kingfisher scan gitlab --group my-group \
  --gitlab-exclude my-group/huge-project \
  --gitlab-exclude 'my-group/**/archive-*'
```

### Scan remote GitLab repository by URL

A Git URL target by itself clones the project repository. When the URL targets GitLab and you pass `--include-contributors`, Kingfisher enumerates contributors and tries to clone **their other public projects** to catch secrets that escape the main repo. Apply `--repo-clone-limit` to cap the total repos cloned during this pivot.

**NOTE**: This may cause you to be temporarily rate-limited by GitLab. Providing a token (`KF_GITLAB_TOKEN`) will provide a higher rate limit.

To include server-side artifacts owned by the project, add `--repo-artifacts`. Kingfisher will retrieve the project's issues, wiki, and snippets and scan them for secrets. These extra requests may take longer and require a `KF_GITLAB_TOKEN` for private projects.

Use `--git-clone-dir` to choose where cloned projects land and `--keep-clones` to preserve them for later review.

```bash
# Scan the repository only
kingfisher scan https://gitlab.com/group/project.git

# Scan the repository plus contributor projects, but cap the crawl
kingfisher scan https://gitlab.com/group/project.git \
  --include-contributors \
  --repo-clone-limit 250

# Keep clones for later manual inspection
kingfisher scan https://gitlab.com/group/project.git \
  --git-clone-dir ./kingfisher-clones \
  --keep-clones

# Include issues, wiki, and snippets
kingfisher scan https://gitlab.com/group/project.git --repo-artifacts

# Private projects or artifacts
KF_GITLAB_TOKEN="glpat-…" \
  kingfisher scan https://gitlab.com/group/private_project.git \
    --repo-artifacts
```

### Scan a self-hosted (Omnibus / Cloud Native) GitLab instance

For GitLab self-hosted (Omnibus, Helm, or Cloud Native), pair the
enumeration flag with a matching validation endpoint, just like with GHE:

- `--api-url <URL>` on `scan gitlab` points the **enumeration / clone** flow at
  the custom GitLab root (typically `https://gitlab.example.com/`).
- `--endpoint gitlab=<URL>` — points the **token validation / revocation**
  flow at the same instance, so any GitLab PATs found in the scanned
  source are checked against your self-hosted GitLab rather than
  `gitlab.com`.

```bash
# 1. Scan a self-hosted group and validate discovered tokens against the same instance
KF_GITLAB_TOKEN="glpat-…" kingfisher scan gitlab \
  --group my-group \
  --include-subgroups \
  --api-url https://gitlab.corp.example.com/ \
  --endpoint gitlab=https://gitlab.corp.example.com

# 2. Scan a single self-hosted GitLab project by URL
KF_GITLAB_TOKEN="glpat-…" kingfisher scan https://gitlab.corp.example.com/group/project.git \
  --endpoint gitlab=https://gitlab.corp.example.com

# 3. Scan ALL groups on a self-hosted GitLab (requires non-default --api-url)
KF_GITLAB_TOKEN="glpat-…" kingfisher scan gitlab \
  --all-groups \
  --api-url https://gitlab.corp.example.com/ \
  --endpoint gitlab=https://gitlab.corp.example.com

# 4. Allow internal destinations only for GitLab rules
KF_GITLAB_TOKEN="glpat-…" kingfisher scan gitlab \
  --group my-group \
  --api-url https://gitlab.internal/ \
  --endpoint gitlab=https://gitlab.internal \
  --enable-internal-ips-for 'betterleaks.gitlab-*'

# 5. Validate a single PAT against self-hosted GitLab without scanning anything
kingfisher validate --rule gitlab-pat \
  --endpoint gitlab=https://gitlab.corp.example.com \
  "glpat-xxxxxxxxxxxxxxxxxxxx"

# 6. Revoke through a Kingfisher custom rule that defines revocation
kingfisher revoke --rules-path ./custom-rules.yml --rule custom.gitlab.pat \
  --endpoint gitlab=https://gitlab.corp.example.com \
  "glpat-xxxxxxxxxxxxxxxxxxxx"
```

### Many endpoints at once: `--endpoint-config`

If you maintain a fleet of self-hosted instances (GHE, self-hosted GitLab,
Gitea, Jira DC, Confluence, Artifactory), put them in a single YAML file
and reference it instead of repeating `--endpoint` on every command:

```yaml
# kingfisher-endpoints.yml
endpoints:
  github: https://ghe.corp.example.com
  gitlab: https://gitlab.corp.example.com
  gitea: https://gitea.corp.example.com
  jira: https://jira.corp.example.com
  confluence: https://wiki.corp.example.com
  artifactory: http://artifactory.internal:8081
```

```bash
KF_GITHUB_TOKEN="ghp_…" KF_GITLAB_TOKEN="glpat-…" kingfisher scan github \
  --organization my-org \
  --api-url https://ghe.corp.example.com/api/v3/ \
  --endpoint-config ./kingfisher-endpoints.yml \
  --allow-internal-ips
```

### Tip: bake the endpoints into `kingfisher.yaml`

Once you've worked out the right flags, capture them as project defaults
so every scan uses the same config:

```bash
kingfisher config init \
  --github-api-url https://ghe.corp.example.com/api/v3/ \
  --gitlab-api-url https://gitlab.corp.example.com/ \
  --endpoint github=https://ghe.corp.example.com \
  --endpoint gitlab=https://gitlab.corp.example.com \
  --allow-internal-ips \
  > kingfisher.yaml

# Then every scan inherits the same self-hosted defaults:
KF_GITHUB_TOKEN="ghp_…" kingfisher scan github --organization my-org \
  --config ./kingfisher.yaml
```

### List GitLab repositories

```bash
kingfisher scan gitlab --group my-group --list-only
# include repositories from all nested subgroups
kingfisher scan gitlab --group my-group --include-subgroups --list-only
# skip specific projects when listing or scanning (supports glob patterns)
kingfisher scan gitlab --group my-group --gitlab-exclude 'my-group/**/legacy-*' --list-only
```

---

## Azure Repos

Azure Repos uses shared Git path selection. The same options work for GitHub,
GitLab, Bitbucket, Gitea and Hugging Face repositories:

```bash
kingfisher scan azure --organization my-org --path-prefix configs/ \
  --skip-path-prefix configs/generated/ --file-extension env --format json
```

Selection uses repository-relative paths before reading Git blobs. Only selected
appearances of shared blobs enter the report. Repository cloning still transfers
Git objects; path selection does not make the clone a partial file download.
Use [`azure-blob`](#azure-blob-storage) for Azure Blob Storage containers.
`--object-cache-dir` applies to S3, GCS, Azure Blob and Hugging Face storage scans.

### Scan Azure Repos organization or collection (requires `KF_AZURE_TOKEN` or `KF_AZURE_PAT`)

```bash
kingfisher scan azure --azure-organization my-org

# Azure Repos Server example
KF_AZURE_PAT="pat" \
  kingfisher scan azure \
    --azure-organization DefaultCollection \
    --base-url https://ado.internal.example/tfs/
```

### Scan specific Azure Repos projects

Projects are specified as `ORGANIZATION/PROJECT`. Repeat the flag for multiple projects.

```bash
kingfisher scan azure --azure-project my-org/payments \
  --azure-project my-org/core-platform
```

### Skip specific Azure repositories during enumeration

Repeat `--azure-exclude` to ignore repositories when scanning organizations or projects. Use identifiers like `ORGANIZATION/PROJECT/REPOSITORY`. Repositories that share the same name as their project can be excluded with `ORGANIZATION/PROJECT`, and gitignore-style patterns such as `my-org/*/archive-*` are also supported.

```bash
kingfisher scan azure --azure-organization my-org \
  --azure-exclude my-org/payments/legacy-service \
  --azure-exclude 'my-org/**/archive-*'
```

### List Azure repositories

```bash
kingfisher scan azure --azure-organization my-org --list-only
# list repositories for specific projects
kingfisher scan azure --azure-project my-org/app --azure-project my-org/api --list-only
# skip specific repositories while listing (supports glob patterns)
kingfisher scan azure \
  --azure-organization my-org \
  --azure-exclude 'my-org/**/experimental-*' \
  --list-only
```

---

## Gitea

### Scan Gitea organization (requires `KF_GITEA_TOKEN`)

```bash
kingfisher scan gitea --organization my-org
# self-hosted example
KF_GITEA_TOKEN="gtoken" \
  kingfisher scan gitea \
    --organization platform \
    --api-url https://gitea.internal.example/api/v1/
```

### Scan Gitea user

```bash
kingfisher scan gitea --user johndoe
```

### Skip specific Gitea repositories during enumeration

Repeat `--gitea-exclude` for each repository you want to ignore when scanning users or organizations. Accepts `owner/repo` identifiers or gitignore-style glob patterns like `team/**/archive-*`.

```bash
kingfisher scan gitea --organization my-org \
  --gitea-exclude my-org/legacy-repo \
  --gitea-exclude 'my-org/**/archive-*'
```

### Scan remote Gitea repository by URL

A Git URL target clones the repository and scans its history. Adding `--repo-artifacts` also clones the repository wiki if one exists. Private HTTPS clones require `KF_GITEA_TOKEN` and `KF_GITEA_USERNAME`; SSH clones use OpenSSH keys or an agent. Access to private artifact APIs still requires `KF_GITEA_TOKEN`.

```bash
# Scan the repository only
kingfisher scan https://gitea.com/org/repo.git

# Include the repository wiki (if present)
KF_GITEA_TOKEN="gtoken" KF_GITEA_USERNAME="org" \
  kingfisher scan https://gitea.com/org/repo.git --repo-artifacts
```

### List Gitea repositories

```bash
kingfisher scan gitea --organization my-org --list-only
# enumerate every organization visible to the authenticated user
KF_GITEA_TOKEN="gtoken" kingfisher scan gitea --all-organizations --list-only
# self-hosted example
KF_GITEA_TOKEN="gtoken" \
  kingfisher scan gitea \
    --user johndoe \
    --api-url https://gitea.internal.example/api/v1/ \
    --list-only
```

---

## Bitbucket

### Scan Bitbucket workspace

```bash
kingfisher scan bitbucket --workspace my-team
# include Bitbucket Cloud repositories from every accessible workspace
KF_BITBUCKET_TOKEN="$BITBUCKET_TOKEN" \
  kingfisher scan bitbucket --all-workspaces
```

### Scan Bitbucket user

```bash
kingfisher scan bitbucket --user johndoe
```

### Include Bitbucket Cloud snippets and their history

Use `--include-snippets` to clone workspace snippets the current caller can
access, including private snippets permitted by their credentials. Snippets are
scanned with full Git history and appear in `--list-only` output.

```bash
kingfisher scan bitbucket --workspace my-team --include-snippets --format json
kingfisher scan bitbucket --user alice --include-snippets --list-only
kingfisher scan bitbucket --all-workspaces --include-snippets
```

The API token needs `read:snippet:bitbucket` access (or the OAuth `snippet`
scope). Bitbucket Server and Data Center do not support this option.

### Skip specific Bitbucket repositories during enumeration

Use `--bitbucket-exclude` to ignore repositories while scanning users, workspaces, or projects. Patterns accept either `owner/repo` (case-insensitive) or gitignore-style globs such as `workspace/**/archive-*`.

```bash
kingfisher scan bitbucket --workspace my-team \
  --bitbucket-exclude my-team/legacy-repo \
  --bitbucket-exclude 'my-team/**/archive-*'
```

### Scan remote Bitbucket repository by URL

A Git URL target clones the repository and scans its files and history. To inspect Bitbucket artifacts such as issues, add `--repo-artifacts`. Private artifacts require credentials (see [Authenticate to Bitbucket](#authenticate-to-bitbucket)).

```bash
# Scan the repository only
kingfisher scan https://bitbucket.org/hashashash/secretstest.git

# Include repository issues
KF_BITBUCKET_TOKEN="$BITBUCKET_TOKEN" \
  kingfisher scan https://bitbucket.org/workspace/project.git --repo-artifacts
```

### List Bitbucket repositories

```bash
kingfisher scan bitbucket --workspace my-team --list-only
# enumerate all accessible workspaces or projects
KF_BITBUCKET_TOKEN="$BITBUCKET_TOKEN" \
  kingfisher scan bitbucket --all-workspaces --list-only
# filter out repositories using glob patterns
kingfisher scan bitbucket \
  --workspace my-team \
  --bitbucket-exclude 'my-team/**/experimental-*' \
  --list-only
```

### Authenticate to Bitbucket

Choose one [Bitbucket credential set](../usage/integrations.md#authenticate-to-bitbucket)
for API discovery and HTTPS cloning. Clear any legacy `KF_BITBUCKET_APP_PASSWORD`
before switching tokens.

### Self-hosted Bitbucket Server

Pass the REST endpoint with `--api-url`. See the [server example](../usage/integrations.md#self-hosted-bitbucket-server)
for project selection, credentials and clone URL selection.

## Hugging Face

Hugging Face hosts git repositories for models, datasets, and Spaces, plus mutable
Xet-backed storage buckets. Kingfisher scans all four resource types.

### Scan Hugging Face user

```bash
kingfisher scan huggingface --huggingface-user <username>
```

### Scan Hugging Face organization

```bash
kingfisher scan huggingface --huggingface-organization <orgname>
```

### Scan specific Hugging Face resources

Scan individual repositories by ID (owner/name) or by passing the full HTTPS URL:

```bash
kingfisher scan huggingface --huggingface-model <owner/model>
kingfisher scan huggingface --huggingface-dataset https://huggingface.co/datasets/<owner>/<dataset>
kingfisher scan huggingface --huggingface-space <owner/space>
```

Scan an entire bucket or a prefix using an ID, Hub URL, or `hf://` URI:

```bash
kingfisher scan huggingface --bucket <owner/bucket>
kingfisher scan huggingface --bucket hf://buckets/<owner>/<bucket>/<prefix>
kingfisher scan huggingface \
    --huggingface-bucket https://huggingface.co/buckets/<owner>/<bucket>/tree/<prefix>
```

User and organization scans automatically include their visible buckets. Bucket
objects honor `--max-file-size`, `--exclude`, and `--no-binary`. Buckets are
mutable and non-versioned, so only their current contents are scanned.

Use `--huggingface-exclude` to omit results returned by user or organization
enumeration. Prefix values with `model:`, `dataset:`, `space:`, or `bucket:`
when you only want to skip a specific resource type.

### Focus Hugging Face buckets and reuse downloaded objects

```bash
kingfisher scan huggingface --bucket owner/data \
  --path-prefix configs/ --path-prefix deployments/ \
  --skip-path-prefix configs/generated/ --file-extension json \
  --object-cache-dir ./object-cache --format json
```

The selection intersects any prefix in the bucket URI. Overlapping targets and
prefixes are combined before listing, and object filters run before downloads.
The existing `--exclude` globs and file-size limit still apply. Page checkpoints
resume an interrupted listing and replay completed pages into a complete report.
Later runs list again and use content hashes, or an available ETag, to reuse
unchanged files. Files without a version identifier are downloaded again.
Pagination links must stay on the configured listing origin and path; cycles
fail clearly. Path and extension selection also applies to models, datasets and
Spaces through their shared Git scanner.

### List Hugging Face scan targets

```bash
kingfisher scan huggingface --huggingface-user <username> --list-only
```

Repository targets are printed as HTTPS git URLs and buckets as
`hf://buckets/<owner>/<bucket>`.

### Authenticate to Hugging Face

Private repositories and buckets require an access token provided through the
`KF_HUGGINGFACE_TOKEN` environment variable. For git authentication the helper
also honours `KF_HUGGINGFACE_USERNAME` (default `hf_user`).

---

## Jira

Kingfisher checks API reachability and credentials before downloading issue
artifacts. Requests use a 30-second timeout unless `--no-timeouts` is set.
Rate-limited requests retry at most three times, honoring numeric `Retry-After`
values up to 30 seconds per retry, then fail with an explicit error.

Use repeatable `--skip-project KEY` flags to omit projects regardless of key
casing. Exclusions are combined with your JQL through the same paginated search;
`ORDER BY` is preserved. For example:

```bash
kingfisher scan jira --url https://example.atlassian.net \
  --jql 'updated >= -30d ORDER BY updated DESC' \
  --skip-project archive --skip-project SANDBOX --all --format json
```

Site URLs may include a reverse-proxy context such as `/jira`, or an explicit
API root such as `/jira/rest/api/2` or `/rest/api/3`. URLs must not contain query
parameters or fragments; use `--jql` for search expressions. Standard Cloud sites use the
Cloud cursor search API; for Cloud on a custom domain, pass its `/rest/api/3`
root explicitly. Server/Data Center uses offset pagination and makes no
Cloud-only per-project status requests.

### Scan Jira issues matching a JQL query

```bash
KF_JIRA_TOKEN="token" kingfisher scan jira --url https://jira.company.com \
    --jql "project = TEST AND status = Open" \
    --max-results 500
```

### Include Jira comments and changelog entries

```bash
KF_JIRA_TOKEN="token" kingfisher scan jira --url https://jira.company.com \
    --jql "project = TEST AND status = Open" \
    --include-comments \
    --include-changelog
```

- `--include-comments` scans `comments.json` and preserves text from embedded
  comment properties, even when Jira returns a separate page of comments.
- `--include-changelog` scans the issue history in `changelog.json`.
- `--include-attachments` downloads each issue's files into `attachments/` for
  scanning, including archives, Office documents and PDFs. Kingfisher skips
  excluded extensions and files larger than `--max-file-size`. It requests
  attachments directly from Jira Cloud so credentials stay with Jira. An
  unreadable attachment produces a warning and the scan continues.
- `--include-project-properties` scans app configuration from
  `/project/{key}/properties` and writes `<PROJECT>/project-properties.json`.
  Findings link to the project. This costs one request per project and one
  per property. Kingfisher warns and skips projects it cannot read.

Kingfisher flattens rich text in descriptions, comments, worklogs and custom
fields to catch secrets split across formatted text. Links and other attributes
go into `<ISSUE>/rich-text-attributes.json` when present. Plain-text copies
preserve quotes, backslashes and line breaks that JSON escapes.

Jira and Confluence requests allow up to three retries in total for rate limits,
gateway errors (502–504), timeouts and interrupted reads. Attachment timeouts
apply per read. Transport errors omit request URLs.

With `--git-clone-dir`, each scan retains downloads under `atlassian-<random>/`
and skips earlier runs. In JSON, `finding.path` links to the issue or page.
`finding.source_file` is relative to the run directory, with `!` between archive
levels, as in `jira_issues/ABC-1/attachments/12-logs.zip!dir/app.log`.

### Scan archived Jira projects

Use `--walk-project KEY` to scan archived projects by issue key (`KEY-1`,
`KEY-2`, …). Repeat it for multiple projects. You can omit `--jql` or combine
both methods. Kingfisher scans each matching issue once.

```bash
KF_JIRA_USER="you@example.com" KF_JIRA_TOKEN="token" kingfisher scan jira \
  --url https://your-site.atlassian.net \
  --walk-project OLDPROJ --max-issue-number 5000 --include-comments
```

Kingfisher checks eight keys at a time, skipping missing or forbidden keys
(404 or 403) and issues moved to other projects. By default, the walk stops
after 300 consecutive misses. Set `--max-issue-number` to specify the last key
and search past long gaps. `--max-results` applies per project, `--all` lifts
that limit, and `--skip-project` excludes projects.

### Scan the last 1,000 Jira issues

```bash
KF_JIRA_TOKEN="token" kingfisher scan jira --url https://jira.mongodb.org \
  --jql 'ORDER BY created DESC' \
  --max-results 1000
```

### Jira Cloud

Use the full `*.atlassian.net` site URL for `--url`. Kingfisher detects Jira Cloud from the hostname and automatically issues JQL searches against the enhanced `/rest/api/3/search/jql` endpoint instead of the legacy `/rest/api/2/search` endpoint, which Atlassian has removed for Cloud sites.

Jira Cloud API tokens authenticate with HTTP Basic auth (account email + token), not a bearer token. Set `KF_JIRA_USER` to your Jira Cloud account email alongside `KF_JIRA_TOKEN` to switch Kingfisher to Basic auth:

```bash
KF_JIRA_USER="user@example.com" KF_JIRA_TOKEN="token" \
  kingfisher scan jira --url https://example.atlassian.net \
    --jql "project = TEST AND status = Open" \
    --max-results 500
```

Generate the API token from [id.atlassian.com](https://id.atlassian.com/manage-profile/security/api-tokens). Jira Server/Data Center Personal Access Tokens keep working as a bearer token when `KF_JIRA_USER` is unset.

Scoped Cloud API tokens only work through the Atlassian API gateway (`--url https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3`). Findings then link to the site address that `/rest/api/3/serverInfo` reports instead of the gateway, so the links open in a browser; with any other `--url` they keep using it.

Searches request `fields=*all`, so issue descriptions and custom text fields are scanned on both Cloud and Server/Data Center. Jira Cloud's search endpoint returns only `id`, `key`, `summary`, and `status` when `fields` is left unset, which would silently exclude descriptions from the scan.

`--max-results` is a total, not a page size: searches page through results 100 issues at a time until that many issues have been collected, following Jira Cloud's cursor or Server/Data Center's offset as appropriate.

Pass `--all` instead of `--max-results` to keep paging for as long as Jira returns issues, stopping only on the last page. `kingfisher scan confluence --all` does the same for CQL queries. The two flags are mutually exclusive.

---

## Confluence

Pagination follows the server's cursor or offset links, including through empty
permission-filtered pages; repeated links fail clearly. Pagination stays on the
configured API origin and context path. URLs may include `/wiki`, another
self-hosted context, or an explicit `/rest/api` root. On a custom domain serving
Cloud under `/wiki`, include that path explicitly. Rate limits retry at most
three times with bounded delays, and requests time out after 30 seconds unless
`--no-timeouts` is set.

### Scan Confluence pages matching a CQL query

```bash
# Bearer token
KF_CONFLUENCE_TOKEN="token" kingfisher scan confluence --url https://confluence.company.com \
    --cql "label = secret" \
    --max-results 500

# Basic auth with username and token
KF_CONFLUENCE_USER="user@example.com" KF_CONFLUENCE_TOKEN="token" \
  kingfisher scan confluence --url https://confluence.company.com \
    --cql "text ~ 'password'" \
    --max-results 500
```

Use the base URL of your Confluence site for `--url`. Kingfisher automatically adds `/rest/api` to the end, so `https://example.com/wiki` and `https://example.com` both work depending on your server configuration. For Confluence Cloud, pass the site URL as-is (`--url https://example.atlassian.net`): Cloud serves its API under a `/wiki` context path, and Kingfisher adds that segment for `*.atlassian.net` hosts, so both that form and the explicit `https://example.atlassian.net/wiki` work. Also set `KF_CONFLUENCE_USER` to your Cloud account email — Confluence Cloud API tokens require Basic auth, not a bearer token. Kingfisher paginates results by following the server-issued `next` link rather than an offset, since Confluence Cloud removed offset-based (`start`) pagination for this endpoint. Through the Atlassian API gateway (`https://api.atlassian.com/ex/confluence/<cloudId>/wiki`) that scoped API tokens require, findings link to the browser address the server reports (`_links.base`) so the links open; with any other `--url` they keep using it.

Generate a personal access token and set it in the `KF_CONFLUENCE_TOKEN` environment variable. By default, Kingfisher sends the token as a bearer token in the `Authorization` header.

To use basic authentication instead, also set `KF_CONFLUENCE_USER` to your Confluence email address; Kingfisher will then send the username and `KF_CONFLUENCE_TOKEN` as a Basic auth header. If the server responds with a redirect to a login page, the credentials are invalid or lack the required permissions.

### Select Confluence content

Kingfisher scans page markup and a plain-text copy with HTML entities decoded.
Use `--cql "type = comment"` to include comments in a search.

- `--include-versions` scans earlier versions of matching pages, blog posts and
  comments on Confluence Cloud. It includes the latest edit note without
  repeating the current body. Findings link to the page version or comment.
- Use `--status archived`, `--status trashed` or `--status draft` to list pages
  and blog posts outside current CQL results. Repeat `--status` or
  `--space KEY` to combine selections. With a status, `--cql` is optional.
  `--max-results` applies separately to the search and the combined status list.
- `--status current` lists current pages and blog posts directly through the
  Cloud API when the search index misses content. Add `--include-attachments`
  to fetch their files. Pages also found by CQL are scanned once.
- `--include-attachments` downloads files returned by an attachment query such
  as `--cql "type = attachment and space = DOCS"`. Upload comments are scanned
  even without file downloads. Kingfisher honors `--max-file-size` and
  `--skip-file-extension`, skips unreadable files with a warning and keeps
  credentials off cross-origin download redirects.
- `--include-databases` scans text cells in databases returned by
  `--cql "type = database"`. This uses an experimental Confluence Cloud API.
  Kingfisher warns and skips databases it cannot read.

```bash
KF_CONFLUENCE_USER="user@example.com" KF_CONFLUENCE_TOKEN="token" \
  kingfisher scan confluence --url https://example.atlassian.net \
    --status archived --status trashed --space DOCS --include-versions
```

---

## Slack

### Scan Slack messages and files matching a search query

```bash
KF_SLACK_TOKEN="xoxp-1234..." kingfisher scan slack "from:username has:link" \
    --max-results 1000

KF_SLACK_TOKEN="xoxp-1234..." kingfisher scan slack "akia" \
    --max-results 1000
```

Kingfisher applies the query to both Slack message search and file search, then downloads matching
files that Slack exposes through an authenticated private URL. `--max-results` applies separately to
messages and files. The token must be a user token with the `search:read` and `files:read` scopes.
Bot tokens (those beginning with `xoxb-`) cannot call the Slack search API.

---

## Microsoft Teams

### Scan Teams messages matching a search query

```bash
KF_TEAMS_TOKEN="eyJ0..." kingfisher scan teams "password OR api_key" \
    --max-results 1000

KF_TEAMS_TOKEN="eyJ0..." kingfisher scan teams "akia" \
    --max-results 1000
```

Supply `KF_TEAMS_TOKEN` with permission to search Teams messages in the
authorized Microsoft 365 work or school account. Kingfisher calls Microsoft
Graph’s `/v1.0/search/query` endpoint with the `chatMessage` entity type.
Search results depend on the account’s access. Check that a known message
is visible before relying on a clean scan.

---

## Postman

Set `KF_POSTMAN_TOKEN` or `POSTMAN_API_KEY` and select a workspace, collection
or environment. The default cap is 100 resources across the scan, including
workspace records. See [Postman integration](../usage/integrations.md#postman) for
additional selectors and limits.

```bash
kingfisher scan postman --workspace "$WORKSPACE_ID" --redact --format json
```

---

## TLS Certificate Validation

Repository HTTPS cloning and updates use native Rustls with platform certificate
trust, independently of the validation-only `--tls-mode` flag. For private CA and
proxy settings, see [native Git transport options](../usage/advanced.md#notable-scan-options).

Kingfisher validates TLS certificates when connecting to endpoints during secret validation (database connections, API calls, JWKS fetching, etc.). The `--tls-mode` flag controls this behavior:

| Mode | Description |
| ---- | ----------- |
| `strict` | **Default.** Full WebPKI certificate validation: trusted CA chain, hostname match, certificate not expired. |
| `lax` | During a scan, permit certificate-verification bypass for rules with `tls_mode: lax`. Direct `validate` applies lax mode globally. |
| `off` | Disable all certificate validation. Use with extreme caution. |

### When to use `--tls-mode=lax`

Prefer `strict`. If a validator must connect to a private service with an
untrusted certificate, check its TLS behavior before enabling `lax`. Hostname
and expiration checks are not guaranteed. The scan-time rule opt-in does not
limit direct `kingfisher validate --tls-mode lax`.

HTTPS credential URIs also always use strict certificate validation because Kingfisher sends the
embedded username and password after the endpoint issues a Basic Auth challenge. The `lax` and
`off` modes still apply to supported database credential URIs.

### Examples

```bash
# Default: strict TLS everywhere
kingfisher scan ./repo

# Lax TLS for opted-in rules such as betterleaks.mongodb-connection-string
kingfisher scan --tls-mode=lax ./repo

# Disable all TLS validation (not recommended)
kingfisher scan --tls-mode=off ./repo
```

The legacy `--ignore-certs` flag is still supported as an alias for `--tls-mode=off`.

---

## SSRF Protection

Kingfisher makes outbound HTTP requests during credential validation, with URLs sometimes constructed from user-controlled data found in scanned content (e.g., domain names extracted alongside API keys). To prevent Server-Side Request Forgery (SSRF), Kingfisher blocks validation requests that would connect to non-public IP addresses.

### What is blocked

By default, validation requests are rejected if the target hostname resolves to any of these address ranges:

| Range | Description |
| ----- | ----------- |
| `127.0.0.0/8`, `::1` | Loopback (localhost) |
| `0.0.0.0/8`, `::` | Unspecified / "this network" (RFC 1122) |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Private networks (RFC 1918) |
| `169.254.0.0/16`, `fe80::/10` | Link-local (includes cloud metadata at `169.254.169.254`) |
| `100.64.0.0/10` | CGNAT / Shared Address Space |
| `fc00::/7` | IPv6 unique-local |
| `2001:db8::/32` | IPv6 documentation (RFC 3849) |
| `::ffff:0:0/96` | IPv4-mapped IPv6 (checked against IPv4 rules) |
| `::/96` | IPv4-compatible IPv6 (deprecated) |
| `240.0.0.0/4` | Reserved for future use (includes broadcast) |
| `fec0::/10` | IPv6 site-local (deprecated, RFC 3879) |
| Multicast, benchmarking ranges | Other reserved ranges |

The CLI disables HTTP redirects during credential validation.

### Allow internal IPs for selected rules

For a trusted Kingfisher YAML rule with [`allow_internal_ips: true`](../rules/overview.md#internal-ip-validation),
pass `--enable-rule-internal-ips` to honor the rule's opt-in. To allow specific rules directly from
the CLI, pass `--enable-internal-ips-for <GLOB>`. This works with either rule format and overrides
`allow_internal_ips: false` or an omitted setting for matching rules.

```bash
kingfisher scan ./repo --rules-path ./internal-rules.yml --enable-rule-internal-ips

kingfisher scan ./repo --rules-path ./custom-rules \
  --enable-internal-ips-for 'custom.intranet-*' \
  --enable-internal-ips-for 'custom.example.vault-token'
```

Patterns match the full, case-sensitive rule ID after loading, including the `custom.` prefix on
custom Betterleaks TOML rules. Use an exact ID for one rule, or quote shell globs so Kingfisher
receives the pattern. Wildcards can match `/` within rule IDs. Repeat the flag to allow more IDs.
You can combine both flags. Other rules keep the default address checks.

For recurring scans, save the settings in [project config](../usage/configuration.md#internal-ip-validation-policy)
and pass it with `--config`.

These options apply to validation in `scan` and `validate`, to validation and revocation
requests made by `revoke --fallbacks`, and to Betterleaks access analysis run by
`blast-radius --rule` or `scan --blast-radius` (alias `--access-map`). Each grant applies
to all destinations checked for the eligible rule. Direct primary `revoke` without
`--fallbacks` can contact internal addresses. Use trusted rule definitions and review
where they can send credentials before granting access.

### `--allow-internal-ips`

For runs that need internal IP access across all rules, use `--allow-internal-ips`.

```bash
# Allow validation against internal IPs for all rules
kingfisher scan --allow-internal-ips ./repo

# Also works with direct validation against a self-hosted endpoint
kingfisher validate --allow-internal-ips \
  --endpoint artifactory=http://localhost:8071 \
  --rule betterleaks.artifactory-api-key \
  "AKCp..."
```

> **Warning:** Only use `--allow-internal-ips` when you trust the content being scanned. Malicious content could cause Kingfisher to make requests to internal services.

---

## Understanding the Scan Summary

The interactive summary includes validation counters. Structured JSON reports expose them in `metadata.summary`.

```
==========================================
Scan Summary:
==========================================
 |Findings....................: 15
 |__Successful Validations....: 3
 |__Failed Validations........: 5
 |__Skipped Validations.......: 6
 |Rules Applied...............: 120
 |__Blobs Scanned.............: 1,234
 |Bytes Scanned...............: 45.2 MB
 |Scan Duration...............: 12s 345ms
 ...
```

### Validation Counters

| Counter | Description |
| ------- | ----------- |
| **Successful Validations** | Findings classified as `Active Credential`. With `--validation-filter actionable`, assumed-valid and locally-derived findings are also counted here so the total matches the actionable set. |
| **Failed Validations** | `Inactive Credential` (provider rejection) or `Invalid Cryptographic Material` (local rejection). |
| **Skipped Validations** | Findings classified as `Validation Skipped` or `Canary Token (Skipped)`, plus assumed-valid and locally-derived findings unless `--validation-filter actionable` is used. |

These summary counters do not cover every validation status. In particular,
`Inconclusive Validation` and `Not Attempted` remain visible on individual findings but do not
have separate summary counters.

### Finding Validation Statuses

Read the validation label or its machine-readable outcome for each finding.

| Finding status | Machine-readable outcome | Meaning |
| -------------- | ------------------------ | ------- |
| **Active Credential** | `verified_active` | A validator verified the credential as active. |
| **Assumed Valid (Not Live-Validated)** | `assumed` | The rule identified secret material with high confidence without proving that the credential is currently usable. It is included by `actionable`, but not by `active`/`--only-valid`. |
| **Locally Derived** | `locally_derived` | Network-free cryptographic validation accepted key material and derived public metadata. This proves structure, not current activity or ownership. It is included by `actionable`, but not by `active`/`--only-valid`. |
| **Invalid Cryptographic Material** | `invalid_material` | Network-free parsing or curve validation rejected the captured material. |
| **Inactive Credential** | `verified_inactive` | A live validator authoritatively rejected the credential. This is different from a network or provider outage. |
| **Inconclusive Validation** | `unavailable` | Validation was attempted, but a timeout, rate limit, server error, validator panic, or similar condition prevented a conclusion. It is neither proof of activity nor proof of inactivity. |
| **Validation Skipped** | `skipped` | Validation was intentionally not attempted because a dependency or other precondition was missing. |
| **Canary Token (Skipped)** | `skipped` | A canary/honey-token match was recognized from the skip list and was deliberately not sent to the provider. |
| **Not Attempted** | `not_attempted` | No validation result was produced—for example, the rule has no validator or `--no-validate` was used. |

`--validation-filter active` (and its `--only-valid` compatibility alias) includes only
`Active Credential` findings. The `actionable` filter additionally includes
`Assumed Valid (Not Live-Validated)` and `Locally Derived`, and excludes every other outcome.
Use `all` to retain inconclusive, skipped, inactive, and not-attempted findings. `--only-valid` and
`--validation-filter` cannot be combined.

In colorized stdout, active credentials use `🔓`. High-confidence assumed-valid secrets use the
same bright color with `🔒`; the icon and explicit status make their lack of live validation clear.

Assumed-valid and locally-derived findings are counted as **Skipped Validations** by default because
no live validation was attempted. With `--validation-filter actionable`, they instead count as
**Successful Validations**, aligning the counter with the actionable output.

### Why Validations Are Skipped

Validations are marked as "skipped" when:

- **Missing dependent rules**: Some rules require values from other rules to validate. For example, an AWS Secret Key rule needs the Access Key ID from the AWS Access Key rule. If the dependent rule wasn't matched, validation cannot proceed.
- **Preconditions not met**: The validation endpoint requires additional context that wasn't available in the scan.

When a validation is skipped, the finding will show:

```
  |Validation......: Validation Skipped
  |__Response......: Validation skipped - missing dependent rules: helper-rule-id
```

---

## Environment Variables

The [integration variables](../usage/integrations.md#environment-variables) table lists
credentials and settings for each provider. Set them in your shell or CI secret
store. Keep credentials out of clone URLs, scan reports and committed config files.

---

## Exit Codes

| Code | Meaning                        |
| ---- | ------------------------------ |
| 0    | No visible findings            |
| 1    | Fatal scan or runtime error    |
| 2    | Invalid command-line arguments |
| 3    | No inputs discovered to scan   |
| 200  | Visible findings discovered    |
| 205  | Visible validated findings discovered |

Finding exit codes (`0`, `200`, `205`) reflect visible matches after
`--only-valid` or `--validation-filter`. An empty filtered result exits 0.
An actionable result with only assumed or locally derived findings exits 200.
A verified active result takes precedence and exits 205. Best-effort
scanning can continue after a repository enumeration or read error and return one
of these codes with partial coverage. Automated workflows should also inspect
`audit.summary.scan_partial`, `audit.summary.scan_failed`, and repository statuses
in structured reports, or use the [repository audit log](../features/repository-audit.md), when
complete coverage is required.

Input discovery can return exit code `3` when, for example, a GitHub user has no
matching repositories or all discovered repositories are excluded. Orchestrators
can use this code without matching the `No inputs to scan` error message. This
condition stops before a scan report is produced.
