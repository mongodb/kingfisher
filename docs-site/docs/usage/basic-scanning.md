---
title: "Basic Scanning"
description: "Learn how to scan files, Git repos, and platforms for secrets with Kingfisher. Includes output formats, filtering, and validation options."
---

# Usage Guide

This guide covers all scan targets and usage patterns for Kingfisher.

## Table of Contents

- [Basic Examples](#basic-examples)
  - [Preview a scan](#preview-a-scan)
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
- [TLS Certificate Validation](#tls-certificate-validation)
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
kingfisher scan github --org example-org --preview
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

```bash
kingfisher scan /path/to/code
## NOTE: This path can refer to:
# 1. a local git repo
# 2. a directory with many git repos
# 3. or just a folder with files and subdirectories

## To explicitly prevent scanning git commit history add:
#   `--git-history=none`
```

### Scan a directory containing multiple Git repositories

```bash
kingfisher scan /projects/mono‑repo‑dir
```

### Scan a Git repository without validation

```bash
kingfisher scan ~/src/myrepo --no-validate
```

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

`--only-valid` is a compatibility alias for `--validation-filter active`. To retain active
credentials and high-confidence secrets marked assumed valid, use:

```bash
kingfisher scan /path/to/repo --validation-filter actionable
```

The available filters are:

| Filter | Included outcomes |
|---|---|
| `all` | Every finding (default) |
| `active` | `verified_active` only |
| `actionable` | `verified_active`, `assumed`, and `locally_derived` |

`--only-valid` is a compatibility alias for `--validation-filter active`. The two options are
mutually exclusive; select `actionable` when both active and assumed-valid findings are required.
Use `all` to retain inconclusive, skipped, inactive, and not-attempted findings.

Each JSON, JSONL, BSON, TOON, and SARIF finding exposes a machine-readable validation outcome.
Human-readable reports distinguish verified-active credentials, high-confidence static secrets,
inactive credentials, inconclusive validation, skipped validation, and findings not live-validated.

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
`properties.validation_outcome`. The stable values are the six outcomes listed under
[Finding Validation Statuses](#finding-validation-statuses).

### Output JSON and capture to a file

```bash
kingfisher scan . --format json | tee kingfisher.json
```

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
checkout scans remain offline and omit the ID, as do gists, snippets, and generic
Git servers without a supported repository metadata API.

### Output TOON for LLM and agent workflows

```bash
kingfisher scan . --format toon
```

Use `--format toon` when Kingfisher is being called by an LLM or agent runtime. The TOON report is optimized for token efficiency, keeps the scan summary up front, and flattens each finding into an easier-to-reason-about row.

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

Every report produced by a repository scan includes an audit manifest with eligible repositories, fetch and scan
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

**Stop Guessing, Start Mapping: Understand Your True Blast Radius**

Finding a leaked credential is only the first step. The critical question isn't just "Is this a secret?"—it's "What can an attacker do with it?"

Kingfisher's blast-radius feature maps a supported credential to its identity, permissions, and
visible resources. Mapping is read-only and best effort; policies and candidate role paths provide
context without proving every possible access.

* Instant Identity Resolution: Immediately identify who the key belongs to—whether it's a specific IAM user, an assumed role, or a service account.
* Visualize the Blast Radius: See exactly which resources (S3 buckets, EC2 instances, projects, storage containers) are exposed and at risk.
 

Add `--blast-radius` (alias `--access-map`) to enrich TOON, JSON, JSONL, BSON, pretty, and SARIF reports with blast-radius data in the `access_map` field, including the resources and permissions the key can access (grouped when identical). AWS and GCP entries can also include policy provenance, hierarchy context, principal attributes, potential identity paths, and bounded read-only probe outcomes under `provider_metadata.authorization_evidence`. AWS entries additionally report assumable roles and their policy-scoped resources; GCP service-account entries report impersonatable service accounts and inherited hierarchy roles, while Google API-key entries report exact read methods accepted by a four-service allowlist without invoking write or billable-workload methods. Blast-radius mapping is included by default in the open-source release.
- If you validated cloud credentials without `--blast-radius`, Kingfisher will remind you on stderr to rerun with the flag so blast-radius results appear in the output.
- Run `kingfisher view ./kingfisher.json` to explore a report locally in a local web UI (opens your browser automatically when a report is provided).
- Or use `kingfisher scan --view-report ...` to generate a JSON report, start the viewer at `http://127.0.0.1:7890`, and open it in your browser.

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

> **Use blast-radius mapping only when you are authorized to inspect the target account, as Kingfisher will issue additional network requests to determine what access the secret grants**

### View blast-radius reports locally

```bash
kingfisher view kingfisher.json
```

The `view` subcommand starts a server (default port `7890`, bind address `127.0.0.1`) that bundles the HTML, CSS, and JavaScript for the blast-radius viewer directly into the Kingfisher binary. Provide a JSON, JSONL, or SARIF report to load it automatically and Kingfisher will open your browser, or open the page and upload a report in the browser. Native reports expose repository audit data in the dedicated Coverage workspace. If port 7890 is already in use, re-run with `--port <PORT>`. To allow access from Docker or other hosts, use `--address 0.0.0.0`.

You can pass multiple files or a directory to combine reports. Findings are deduplicated by fingerprint. Non-matching files in a directory are silently skipped (no recursion).

```bash
# Combine multiple report files
kingfisher view report1.json report2.jsonl

# Load all JSON/JSONL/SARIF reports from a directory
kingfisher view ./reports/
```

The browser-based viewer also supports loading multiple files via drag-and-drop or the file picker, with the same fingerprint-based deduplication.

#### Report viewer (local and hosted)

The viewer starts in an investigation workspace with an overview queue, findings, repository
coverage, and Blast Radius. Open reports from the header or drop files into the compact import bar.
The overview connects credential validity to mapped identities and collection gaps.

![HTML triager resource map with a synthetic AWS identity and recorded resources](../assets/screenshots/blast-radius-map.jpg)

In **Blast Radius**, filter by provider or evidence type and expand an identity to inspect its
policy provenance, candidate role paths, accepted API methods, and recorded resources. Conditions,
exclusions, and unknown coverage remain visible. The **Resource map** provides a separate visual
view. New blast-radius results automatically include permission categories, evidence explanations,
and coverage gaps using the same provider results, without extra API calls. The viewer uses these
for priorities, labels, filters, and counts while the report's original severity and scan alert
behavior stay unchanged. Older reports remain supported.

![Blast-radius investigation with policy and capability evidence](../assets/screenshots/blast-radius-investigation.jpg)

These screenshots use the [synthetic investigation report](../viewer/investigation-demo.json), which
contains no usable credentials. See [risk explanations and collection limits](../features/blast-radius.md#risk-and-coverage).

The same viewer that powers `kingfisher view` and `--view-report` also accepts **SARIF 2.1.0**, **Gitleaks JSON**, and **TruffleHog JSON/JSONL** as imported report formats, and is published in two forms:

1. **Local CLI viewer** — bundled into every Kingfisher binary. No external services, no install step beyond Kingfisher itself.

   ```bash
   # Open a Kingfisher scan
   kingfisher view kingfisher.json

   # Open Kingfisher SARIF output
   kingfisher view kingfisher.sarif

   # Open a Gitleaks report
   kingfisher view gitleaks-report.json

   # Open a TruffleHog report
   kingfisher view trufflehog-report.jsonl

   # Merge multiple reports (deduplicated by fingerprint / secret identity)
   kingfisher view kingfisher.json kingfisher.sarif gitleaks.json trufflehog.jsonl

   # Or drop a directory of reports in and the viewer will ingest JSON/JSONL/SARIF files
   kingfisher view ./reports/
   ```

   `kingfisher view` starts a tiny local web server (default `127.0.0.1:7890`) and opens the report automatically in your browser. Use `--address 0.0.0.0` to expose the viewer from a container or remote host, and `--port <PORT>` if `7890` is busy.

2. **Hosted viewer** — [https://mongodb.github.io/kingfisher/viewer/](https://mongodb.github.io/kingfisher/viewer/)

   A static, upload-based copy of the same UI published on GitHub Pages. Drag a Kingfisher, SARIF, Gitleaks, or TruffleHog report into the page and triage it in your browser. Everything runs client-side — no reports leave your machine. Useful when you want to share a link rather than a binary, or triage a report on a machine that doesn't have Kingfisher installed.

In the findings table, select one finding, several findings, or a secret group and choose
**Copy revalidation commands** or **Copy revocation commands**. The viewer copies commands already supplied by supported reports,
deduplicates identical commands, and reports selections without a usable command. Group selection
includes its occurrences; the header checkbox selects all filtered findings across pages. Selection
persists across filters until cleared or another report is loaded. Run the commands in a terminal
and load fresh results afterward; this offline viewer does not execute provider actions.

Search also matches rule IDs and recorded commit authors. Finding details show commit dates and
authors, keep technical identifiers expandable, and explain the revoke-then-verify workflow.
Commit dates are source evidence, not proof of when a repository became public.

#### Why use a visual viewer / triager for Gitleaks, TruffleHog, and Kingfisher output?

Raw JSON and SARIF output from Kingfisher, Gitleaks, and TruffleHog are excellent input for CI, ticketing systems, and SIEMs, but they're not how a human makes rotation and risk decisions. The viewer gives security engineers:

- **A skimmable overview** — findings are grouped by detector, rule, file, and repository, with counts and validation state, instead of one JSON object per line.
- **Cross-tool triage in one UI** — import a Gitleaks scan, a TruffleHog scan, and a Kingfisher scan of the same codebase into the same session and look at them side-by-side with deduplication, instead of reconciling three different schemas.
- **Clear "this is live" signals** — validated Kingfisher findings and TruffleHog-verified findings are surfaced as `Active Credential` so you rotate proven-live keys first; high-confidence static findings are explicitly marked `Assumed Valid (Not Live-Validated)`, while other findings without a live result are marked `Not Attempted`.
- **Fingerprint-aware deduplication** — the same secret appearing across multiple reports, directories, or scan runs collapses to one entry.
- **Blast-radius context** — when a Kingfisher report was produced with `--blast-radius`, the viewer starts with investigation details for identities, policies, and role grants. Switch to the interactive map to trace recorded resources and permissions without digging through nested JSON.
- **A shareable, offline-friendly workbench** — runs locally via `kingfisher view` or via the hosted static page; nothing about the report is exfiltrated.

Gitleaks and TruffleHog are great at surfacing candidate matches. Kingfisher's viewer turns their candidates (and its own) into a triageable workflow without changing the scanner you already use.

#### Caveats for imported reports

Imported Gitleaks, TruffleHog, and generic SARIF reports are display-oriented. Kingfisher-produced SARIF can restore compatible validation status, command, fingerprint, and `access_map` properties when present, but generic SARIF does not carry Kingfisher-native `access_map` data and cannot be driven by `kingfisher validate` / `revoke`. Imported fingerprints use the report's native fingerprint when available, otherwise the viewer synthesizes one from rule, location, and snippet data. TruffleHog findings marked as verified are shown as verified-active credentials; all other imported findings are treated as not attempted rather than inactive. For full validation context and blast-radius mapping, re-scan with Kingfisher and add `--blast-radius` when appropriate.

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

When you already know a secret's type and have the raw value, use `kingfisher validate` to check if it's still active—without needing the surrounding context that detection rules require.

This is useful for:
- Re-validating a known secret from a previous scan
- Checking if a credential is still active before rotation
- Validating secrets from external sources (password managers, ticketing systems, etc.)

> **Note:** Betterleaks built-in rules use the `betterleaks.` namespace and selected Veles rules use
> `veles.`. The prefix is optional for short selectors: `--rule github-pat` is equivalent to
> `--rule betterleaks.github-pat`.

To reduce API pressure during validation, you can limit request rate:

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
kingfisher validate --rule postgres \
  "postgres://admin:password@db.example.com:5432/mydb"

# JWT token
kingfisher validate --rule jwt \
  "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
```

**Supported validators:** Betterleaks validation expressions are imported by default, including HTTP and supported cloud helpers. Kingfisher also uses `CredentialUri` to validate imported HTTPS credential URIs with Basic Auth after an explicit unauthenticated challenge, and to route PostgreSQL, MySQL/MariaDB, MongoDB, and supported JDBC inputs to database validators. Kingfisher custom rules can use HTTP, Grpc, AWS, GCP, MongoDB, MySQL, Postgres, JDBC, CredentialUri, JWT, Azure Storage, Coinbase, raw validators, and local Ethereum validation.

**Exit codes:** Returns `0` if any matching rule validates the secret as valid, `1` if all are invalid or an error occurred.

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

For supported provider flows, this lets an authorized defender contain the credential without first
finding the employee who created or leaked it. That matters when ownership is unclear or the person
has changed teams or left the company. The boundary is deliberately conservative: Kingfisher does
not offer a revoke command when it cannot safely identify the exact credential or bind the values a
provider requires. Review the target first, because revoking a credential can interrupt workloads
that still use it.

This is useful for:
- Responding to a leaked credential quickly
- Revoking tokens discovered during incident response
- Containing credentials whose original owner is unavailable
- Automating cleanup after rotation

HTTP revocation defaults to `--retries 0`; an explicit retry count applies only to HTTP 429
responses. Timeouts, transport errors and server failures may follow an applied mutation,
so they are reported as unknown without retries. AWS IAM mutations retry only definitive
throttling responses, with at most three attempts. A failing HTTP rule retains the outcomes
of earlier rules and processing continues for the remaining selected rules.

```bash
# Revoke a mapped Betterleaks GitHub PAT
kingfisher revoke --rule github-pat "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# AWS expects the secret access key positionally and the access-key ID as AKID
kingfisher revoke --rule aws-access-token \
  --var AKID=AKIAIOSFODNN7EXAMPLE \
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Revoke with a custom rule that defines `revocation:`
kingfisher revoke \
  --rules-path ./custom-rules.yml \
  --rule custom.provider.token \
  "secret"

# JSON output for scripting
kingfisher revoke \
  --rules-path ./custom-rules.yml \
  --rule custom.provider.token \
  "secret" \
  --format json

# TOON output for LLMs and agent tooling
kingfisher revoke \
  --rules-path ./custom-rules.yml \
  --rule custom.provider.token \
  "secret" \
  --format toon
```

**Exit codes:** Returns `0` if any matching rule reports a successful revocation, `1` if all are failures or an error occurred.

JSON and TOON output include `revocation_status`; use it to distinguish confirmed failure from
an unknown AWS mutation outcome. See [revocation providers](../features/revocation.md#aws-access-keys)
for responder credentials, regions, and AWS action selection.

**Passing additional values (`--arg` and `--var`):** Works the same as `kingfisher validate` when a revocation request requires extra variables.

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

`--exclude` skips any file or directory whose path matches this glob pattern (repeatable, uses gitignore-style syntax, case sensitive)

```bash
# Scan source but skip likely unit / integration tests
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

Most `kingfisher scan` flags can be set as project defaults via a
`kingfisher.yaml` file. CLI flags always win; config values fill in
defaults. Lists are concatenated.

The config file is **never auto-discovered** — pass `--config FILE`
explicitly or it is not loaded.

**Step 1 — generate the config from your existing CLI command** (don't
write the YAML by hand):

```bash
kingfisher config init \
  --confidence high \
  --redact \
  --exclude vendor/ \
  --exclude '**/node_modules/**' \
  --format sarif \
  --output ./kingfisher.sarif \
  --alert-webhook https://hooks.slack.com/services/T0/B0/AAA \
  > kingfisher.yaml
```

The resulting `kingfisher.yaml`:

```yaml
# kingfisher.yaml — generated by `kingfisher config init`.
scan:
  confidence: high
  redact: true
output:
  format: sarif
  path: ./kingfisher.sarif
filters:
  exclude:
    - vendor/
    - "**/node_modules/**"
alerts:
  webhooks:
    - url: https://hooks.slack.com/services/T0/B0/AAA
```

**Step 2 — run the scan, passing the config explicitly:**

```bash
kingfisher scan . --config ./kingfisher.yaml
```

You can override any config value on the CLI for a single run:

```bash
kingfisher scan . --config ./kingfisher.yaml --confidence low
# scan.confidence: high in YAML → CLI flag wins, runs at low confidence
```

See [`docs/CONFIG.md`](../usage/configuration.md) for the full schema and precedence rules.

### Scan changes in CI pipelines

### Changes in the last N hours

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

### Commit ranges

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

> **Deprecated**
> Older documentation may refer to legacy provider flags such as
> `--github-user`, `--gitlab-group`, `--bitbucket-workspace`,
> `--slack-query`, `--jira-url`, `--confluence-url`, `--s3-bucket`,
> `--gcs-bucket`, and `--docker-image`. Use the
> `kingfisher scan <provider>` subcommands below instead.

---

## AWS S3

You can scan S3 objects directly:

```bash
kingfisher scan s3 bucket-name [--prefix path/]
```

### Focus a scan and reuse downloaded objects

Repeat the four object filters to select multiple prefixes and extensions:

```bash
kingfisher scan s3 shared-bucket \
  --path-prefix configs/ --path-prefix deployments/ \
  --skip-path-prefix configs/generated/ \
  --file-extension json --file-extension yaml --file-extension env \
  --skip-file-extension bak --format json
```

Prefix comparisons are literal and case sensitive: `configs` also matches
`configs2/`. Use a trailing slash (`configs/`) to select a directory. Extensions
match the final filename suffix, ignore case, and accept a leading dot; `env` includes `.env`.
Exclusions take precedence. Folder-marker objects are skipped. Filters are
applied before `GetObject`, so excluded objects are never downloaded.
`--prefix` keeps its existing single-scope meaning. When combined with
`--path-prefix`, the scan uses their intersection and never expands that scope.

Included prefixes are pushed into `ListObjectsV2` requests. Duplicate and nested
prefixes collapse into disjoint listing scopes, and each scope paginates
independently. An identity restricted by an IAM `s3:prefix` condition can scan
its permitted scopes without listing the bucket root. Grant `s3:ListBucket` for
those prefixes and `s3:GetObject` for the selected objects. The scoped listing
itself checks access; no unscoped bucket-list probe is required.

Add `--object-cache-dir ./s3-state` to save page checkpoints and downloaded content:

```bash
kingfisher scan s3 shared-bucket --path-prefix configs/ \
  --object-cache-dir ./s3-state --profile security --format json
```

Repeat the command after interruption to resume each scoped listing from its
last completed page. Completed pages are replayed from local content, so the
new report includes those findings too. After a completed run, the next run
lists afresh and downloads only new or changed objects, comparing ETag,
last-modified time and size. Cached objects are scanned again under the current
rules and deleted objects disappear from the report. Objects without an ETag
are always downloaded. The cache root stores each source in a separate hashed
subdirectory. S3, GCS, Azure Blob containers and Hugging Face buckets can share a
root. Each source entry is bound to its exact selection policy; use a different
root when changing that policy. Concurrent use of the same source entry is rejected. Page checkpoints
append only that page’s metadata; a successful scan compacts the full manifest once,
avoiding repeated rewrites of all earlier objects. An interrupted final append is
discarded on resume, and its unfinished page is listed again.

The state directory contains source object content, which may include secrets;
store it with the same access controls as the source. Object keys are hashed
into local filenames, and cached content is checked against saved digests. Keep
the complete directory to resume; deleting it starts
a fresh scan. Resumption covers the interrupted listing, rather than an atomic
snapshot of a bucket changing during the scan. If S3 expires a saved listing
token, use a fresh state directory to list again.

Credential resolution happens in this order:

1. `KF_AWS_KEY` and `KF_AWS_SECRET` environment variables (optionally `KF_AWS_SESSION_TOKEN` for temporary credentials)
2. `--profile` pointing to a profile in `~/.aws/config` (works with AWS SSO)
3. anonymous access for public buckets

If `--role-arn` is supplied, the credentials from steps 1–2 are used to assume that role.

**Examples:**

```bash
# using explicit keys
export KF_AWS_KEY=AKIA...
export KF_AWS_SECRET=g5nYW...
kingfisher scan s3 some-example-bucket

# Above can also be run as:
KF_AWS_KEY=AKIA... KF_AWS_SECRET=g5nYW... kingfisher scan s3 some-example-bucket

# using a local profile (e.g., SSO) that exists in your AWS profile (~/.aws/config)
kingfisher scan s3 some-example-bucket --profile default

# anonymous scan of a bucket, while providing an object prefix to only scan subset of the s3 bucket
kingfisher scan s3 awsglue-datasets \
  --prefix examples/us-legislators/all

# assuming a role when scanning
kingfisher scan s3 some-example-bucket \
  --role-arn arn:aws:iam::123456789012:role/MyRole

# anonymous scan of a public bucket
kingfisher scan s3 some-example-bucket
```

**Docker example:**

```bash
docker run --rm \
  -e KF_AWS_KEY=AKIA... \
  -e KF_AWS_SECRET=g5nYW... \
  ghcr.io/mongodb/kingfisher:latest \
    scan s3 bucket-name
```

---

## Google Cloud Storage

Use the `gcs` scan subcommand to stream objects directly from Google Cloud Storage. Authentication uses Application Default Credentials, so you can provide a service-account JSON file via the `GOOGLE_APPLICATION_CREDENTIALS` environment variable or by passing `--service-account`. Public buckets work without credentials.

```bash
kingfisher scan gcs bucket-name

# scan a sub-tree inside the bucket
kingfisher scan gcs bucket-name --prefix path/to/data/

# supply a service-account key explicitly
kingfisher scan gcs bucket-name --service-account /path/to/key.json
```

**Functional example:**

```bash
kingfisher scan gcs cloud-samples-data --prefix "storage/"
```

---

GCS supports the same shared path and extension selection as S3, with prefixes
sent directly to the object-list API. Repeat the flags to choose multiple scopes:

```bash
kingfisher scan gcs bucket-name \
  --path-prefix configs/ --path-prefix deployments/ \
  --skip-path-prefix configs/generated/ --file-extension env \
  --object-cache-dir ./object-cache --format json
```

`--prefix` intersects with `--path-prefix`. Exclusions are checked before object
downloads. Cache checkpoints resume each scope independently; completed pages
are replayed into the new report. Fresh runs list again and use object generation,
modification time and size to reuse unchanged content. Downloads request the
listed generation. If that generation disappears, Kingfisher refreshes the object
metadata and retries once with the current generation. Deleted or repeatedly changing
objects are skipped with a warning and reconsidered on the next scan; permission
errors still fail the scan. Cached content always retains the generation actually
downloaded. Objects without a generation or ETag are downloaded again.

## Azure Blob Storage

Scan the current blobs in one container by passing its HTTPS URL. Use a URL without
credentials or query parameters; keep SAS tokens in the environment. Sovereign-cloud
and custom Blob endpoints work with the same syntax. For Azure DevOps repositories,
use [Azure Repos](#azure-repos).

```bash
# Container-level SAS with read (r) and list (l) permissions
KF_AZURE_STORAGE_SAS="sv=...&sp=rl&sig=..." kingfisher scan azure-blob \
  https://myaccount.blob.core.windows.net/my-container --format json

# Apply shared selection before downloading and save resumable checkpoints/content
KF_AZURE_STORAGE_SAS="sv=...&sp=rl&sig=..." kingfisher scan azure-blob \
  https://myaccount.blob.core.windows.net/my-container \
  --path-prefix configs/ --path-prefix deploy/ --skip-path-prefix configs/generated/ \
  --file-extension env --file-extension json --skip-file-extension bak \
  --object-cache-dir ./object-cache --format json

# Account key; signing account is inferred from standard *.blob.core.* endpoints
KF_AZURE_STORAGE_KEY="..." kingfisher scan azure-blob \
  https://myaccount.blob.core.windows.net/my-container --format json

# Existing Microsoft Entra token for the Storage resource
KF_AZURE_STORAGE_TOKEN="..." kingfisher scan azure-blob \
  https://myaccount.blob.core.windows.net/my-container --format json

# Public container with anonymous list/read access: omit all storage credentials
kingfisher scan azure-blob https://myaccount.blob.core.windows.net/public --format json

# Azurite or a custom endpoint: specify the signing account explicitly
KF_AZURE_STORAGE_ACCOUNT="devstoreaccount1" KF_AZURE_STORAGE_KEY="..." \
  kingfisher scan azure-blob http://127.0.0.1:10000/devstoreaccount1/my-container --format json
```

Set exactly one authentication variable: `KF_AZURE_STORAGE_SAS`,
`KF_AZURE_STORAGE_KEY` (base64 account key), or `KF_AZURE_STORAGE_TOKEN`
(bearer access token). Set `KF_AZURE_STORAGE_ACCOUNT` with a key when using a custom
hostname or emulator. These variables are separate from Azure Repos PATs.
Entra tokens need Storage data-plane access, such as the **Storage Blob Data Reader**
role; acquire a token for `https://storage.azure.com/` that stays valid for the scan.
Kingfisher uses the supplied token directly and does not acquire or refresh it.
Anonymous scans require container-level public listing as well as blob reading.

Prefixes are container-relative and literal; repeat `--path-prefix` to scan several
scopes. Nested scopes are collapsed, skip selectors win, and extensions are matched
case-insensitively. Listing follows continuation markers even through empty pages
and rejects cycles. Downloads first use the listed ETag as an `If-Match` condition.
If a concurrent replacement returns HTTP 412, Kingfisher fetches the current blob
once and caches it with its response ETag, never the stale listing identity. A blob
deleted after listing is skipped with a warning and reconsidered on the next scan.
Other download errors still fail the scan.
`--max-file-size` is applied before downloads where sizes are available and while
reading response bodies. Requests have a 30-second deadline unless `--no-timeouts`
is set; throttling and service-unavailable responses have bounded retries.

`--object-cache-dir` shares the [object cache behavior](#focus-a-scan-and-reuse-downloaded-objects)
used by the other storage sources: resume completed pages after interruption,
rescan cached content for complete reports, and download only changed blobs on a
subsequent completed run. Protect the directory as sensitive scan input. The cache
identity includes the endpoint and container, excludes credentials, and binds the
selection and size policy. Start a different cache directory after changing that
policy. Listings cover current blobs, excluding snapshots and deleted versions;
archive-tier blobs must already be readable. HTTP is accepted only for loopback
emulators, and redirects are rejected.

## Docker Images

Kingfisher first tries to export a locally available image through the Docker Engine API using
Bollard. If the API fails, it tries the Docker CLI when available. Registry pulls via OCI
are used when the image is absent locally or Docker is not installed. Inspection and export
errors are surfaced instead of substituting a registry image with the same tag. Archive scans
do not require Docker.
Local image lookup honors `DOCKER_HOST`, `DOCKER_CONTEXT`, and the active Docker context.
A non-empty `DOCKER_HOST` takes precedence over `DOCKER_CONTEXT`, matching the Docker CLI.
Contexts requiring TLS certificate material or SSH use the Docker CLI fallback.
TLS environment settings (`DOCKER_TLS`, `DOCKER_TLS_VERIFY`, and `DOCKER_CERT_PATH`)
also use the Docker CLI fallback, which applies Docker's certificate and verification settings.
This requires the Docker CLI, including when `DOCKER_TLS_VERIFY` is present but empty.
Local images require daemon access; registry credentials apply only to pulls.
A non-empty `DOCKER_API_VERSION` uses the Docker CLI fallback to honor the pinned API version.

Docker API negotiation and inspection wait up to 10 seconds for response headers; export
requests wait up to 600 seconds for response headers. Export streaming, extraction, and
Docker CLI operations have no overall timeout. An API failure may cause the CLI to repeat
the full export.
Docker API export downloads are capped at 4 GiB before writing an excess chunk to disk.
Exceeding this limit fails the export without retrying through the CLI. `--unlimited` disables
the byte limit.

To use Podman, point `DOCKER_HOST` at its running Docker-compatible API socket
(for rootless Linux, `unix://$XDG_RUNTIME_DIR/podman/podman.sock`).
Podman socket discovery and a `podman` CLI fallback are not enabled.

To skip local image lookup, registry access, and `docker save`, scan a Docker or OCI image archive
directly with `--archive`. Archive inputs include files produced by `docker save`. Supported archive
formats are `.tar`, `.tar.gz`, `.tar.gzip`, `.tgz`, `.tar.bz2`, `.tar.bzip2`, and `.tar.xz`.

Registry authentication happens *in this order*:

1. **`KF_DOCKER_TOKEN`** env var  
   - If it contains `user:pass`, it's used as Basic auth
   - Otherwise it's sent as a Bearer token
2. **Docker registry credentials**
   - Checks `credHelpers` (per-registry) and `credsStore` in `~/.docker/config.json`
     or `DOCKER_CONFIG/config.json`.
   - Falls back to the legacy `auths` → `auth` (base64) entries.  
3. **Anonymous** (no credentials)

```bash
# 1) Scan public or already-pulled image
kingfisher scan docker ghcr.io/owasp/wrongsecrets/wrongsecrets-master:latest-master

# 2) For private registries, explicitly set KF_DOCKER_TOKEN:
#    - Basic auth:     "user:pass"
#    - Bearer only:    "TOKEN"
export KF_DOCKER_TOKEN="AWS:$(aws ecr get-login-password --region us-east-1)"
kingfisher scan docker \
  some-private-registry.dkr.ecr.us-east-1.amazonaws.com/base/amazonlinux2023:latest

# 3) Or rely on your Docker CLI login/keychain:
#    (e.g. aws ecr get-login-password … | docker login …)
kingfisher scan docker private.registry.example.com/my-image:tag

# 4) Scan a Docker image archive created by docker save:
docker pull ghcr.io/owasp/wrongsecrets/wrongsecrets-master:latest-master
docker save ghcr.io/owasp/wrongsecrets/wrongsecrets-master:latest-master -o image.tar
kingfisher scan docker --archive image.tar
gzip -k image.tar
kingfisher scan docker --archive image.tar.gz
```

---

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

```bash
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
  --github-exclude alice/*-archive
```

### Include a GitHub user's gists

Pass `--include-gists` with one or more `--user` values to clone and scan their
public gists with full Git history. Gists also appear in `--list-only` output and
count toward `--repo-clone-limit`.

```bash
kingfisher scan github --user alice --include-gists --format json
kingfisher scan github --user alice --include-gists --list-only
```

The option requires `--user` and cannot be combined with `--public-events`.
Repository type and exclusion filters apply to repositories, not gists.

### Skip specific GitHub repositories during enumeration

Repeat `--github-exclude` for every repository you want to ignore when scanning users or organizations. You can provide exact repositories like `OWNER/REPO` or gitignore-style glob patterns such as `owner/*-archive` (matching is case-insensitive).

```bash
kingfisher scan github --organization my-org \
  --github-exclude my-org/huge-repo \
  --github-exclude my-org/*-archive
```

### Scan remote GitHub repository

Pass a repository URL as a positional scan target to clone and scan its files and history. (The legacy `--git-url` flag still works but is deprecated.) When the URL targets GitHub and you pass `--include-contributors`, Kingfisher enumerates repository contributors and attempts to clone the public repos owned by those contributors—a common offensive and blue-team pivot when developers leak secrets in personal or side projects. By default Kingfisher excludes forks; pass `--github-repo-type all` to include them or `--github-repo-type fork` for forks only. Use `--repo-clone-limit` to cap how many repositories are cloned during this enumeration.

**NOTE**: This may cause you to be temporarily rate-limited by GitHub. Providing a token (`KF_GITHUB_TOKEN`) will provide a higher rate limit.

To inspect related server-side data, supply `--repo-artifacts`. This flag pulls down the repository's issues (including pull requests), wiki, and any public gists owned by the repository owner and scans them for secrets. Fetching these extras counts against API rate limits and private artifacts require a `KF_GITHUB_TOKEN`.

Use `--git-clone-dir` to choose where cloned repositories land and `--keep-clones` to preserve them for follow-on analysis.

> **Why can scanning a remote URL report fewer findings than scanning a local checkout?**. 
> 
> Remote clones default to `--mirror`/bare mode so Kingfisher only reads the Git history. When you point Kingfisher at an existing working tree (for example `kingfisher scan ./repo`), it enumerates both the filesystem contents *and* the Git history. Any secrets that are present in the checked-out files therefore appear twice: once from the working tree path and once from the commit where the secret entered the history. To replicate the remote behavior locally, either scan a bare clone or disable history scanning with `--git-history none` when targeting a working tree.

```bash
# Scan the repository only
kingfisher scan github.com/org/repo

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

- `--github-api-url <URL>` — points the **enumeration / clone** flow at the
  custom API root (typically `https://ghe.example.com/api/v3/`).
- `--endpoint github=<URL>` — points the **token validation / revocation**
  flow at the same instance, so any GitHub PATs Kingfisher discovers in the
  scanned source are checked against your GHE rather than `api.github.com`.

```bash
# 1. Scan every org repo on GHE and validate discovered tokens against the same instance
KF_GITHUB_TOKEN="ghp_…" kingfisher scan github \
  --organization my-org \
  --github-api-url https://ghe.corp.example.com/api/v3/ \
  --endpoint github=https://ghe.corp.example.com

# 2. Scan a single GHE repo by URL (positional target)
KF_GITHUB_TOKEN="ghp_…" kingfisher scan https://ghe.corp.example.com/org/repo.git \
  --endpoint github=https://ghe.corp.example.com

# 3. Scan ALL orgs on a GHE instance (requires non-default --github-api-url)
KF_GITHUB_TOKEN="ghp_…" kingfisher scan github \
  --all-orgs \
  --github-api-url https://ghe.corp.example.com/api/v3/ \
  --endpoint github=https://ghe.corp.example.com

# 4. GHE on a private network — add --allow-internal-ips so the validator
#    can reach RFC1918 / loopback hosts (SSRF guard is on by default).
KF_GITHUB_TOKEN="ghp_…" kingfisher scan github \
  --organization my-org \
  --github-api-url https://ghe.internal/api/v3/ \
  --endpoint github=https://ghe.internal \
  --allow-internal-ips

# 5. Validate a single PAT against GHE without scanning anything
kingfisher validate --rule github-pat \
  --endpoint github=https://ghe.corp.example.com \
  "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# 6. Revoke through a Kingfisher custom rule that defines revocation
kingfisher revoke --rules-path ./custom-rules.yml --rule custom.github.pat \
  --endpoint github=https://ghe.corp.example.com \
  "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

> **Why two URLs?** `--github-api-url` is the GHE *cloning* root that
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
  --gitlab-exclude my-group/**/archive-*
```

### Scan remote GitLab repository by URL

A Git URL target by itself clones the project repository. When the URL targets GitLab and you pass `--include-contributors`, Kingfisher enumerates contributors and tries to clone **their other public projects** to catch secrets that escape the main repo. Apply `--repo-clone-limit` to cap the total repos cloned during this pivot.

**NOTE**: This may cause you to be temporarily rate-limited by GitLab. Providing a token (`KF_GITLAB_TOKEN`) will provide a higher rate limit.

To include server-side artifacts owned by the project, add `--repo-artifacts`. Kingfisher will retrieve the project's issues, wiki, and snippets and scan them for secrets. These extra requests may take longer and require a `KF_GITLAB_TOKEN` for private projects.

Use `--git-clone-dir` to choose where cloned projects land and `--keep-clones` to preserve them for later review.

```bash
# Scan the repository only
kingfisher scan gitlab.com/group/project.git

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

- `--gitlab-api-url <URL>` — points the **enumeration / clone** flow at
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
  --gitlab-api-url https://gitlab.corp.example.com/ \
  --endpoint gitlab=https://gitlab.corp.example.com

# 2. Scan a single self-hosted GitLab project by URL
KF_GITLAB_TOKEN="glpat-…" kingfisher scan https://gitlab.corp.example.com/group/project.git \
  --endpoint gitlab=https://gitlab.corp.example.com

# 3. Scan ALL groups on a self-hosted GitLab (requires non-default --gitlab-api-url)
KF_GITLAB_TOKEN="glpat-…" kingfisher scan gitlab \
  --all-groups \
  --gitlab-api-url https://gitlab.corp.example.com/ \
  --endpoint gitlab=https://gitlab.corp.example.com

# 4. Self-hosted GitLab on a private network — add --allow-internal-ips so
#    the validator can reach RFC1918 / loopback hosts.
KF_GITLAB_TOKEN="glpat-…" kingfisher scan gitlab \
  --group my-group \
  --gitlab-api-url https://gitlab.internal/ \
  --endpoint gitlab=https://gitlab.internal \
  --allow-internal-ips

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
  --github-api-url https://ghe.corp.example.com/api/v3/ \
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
kingfisher scan gitlab --group my-group --gitlab-exclude my-group/**/legacy-* --list-only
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
  --azure-exclude my-org/**/archive-*
```

### List Azure repositories

```bash
kingfisher scan azure --azure-organization my-org --list-only
# list repositories for specific projects
kingfisher scan azure --azure-project my-org/app --azure-project my-org/api --list-only
# skip specific repositories while listing (supports glob patterns)
kingfisher scan azure \
  --azure-organization my-org \
  --azure-exclude my-org/**/experimental-* \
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
  --gitea-exclude my-org/**/archive-*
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
  --bitbucket-exclude my-team/**/archive-*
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
  --bitbucket-exclude my-team/**/experimental-* \
  --list-only
```

### Authenticate to Bitbucket

Kingfisher supports Bitbucket Cloud and Bitbucket Server credentials:

- **Workspace API token (Cloud)** – set `KF_BITBUCKET_TOKEN`. Kingfisher automatically uses the token for Bitbucket REST APIs and authenticates git operations as `x-token-auth`.
- **Bitbucket Server token** – set `KF_BITBUCKET_USERNAME` and either `KF_BITBUCKET_TOKEN` or `KF_BITBUCKET_PASSWORD`.
- **Legacy app password (Cloud)** – set `KF_BITBUCKET_USERNAME` and `KF_BITBUCKET_APP_PASSWORD`.
- **OAuth/PAT token** – set `KF_BITBUCKET_OAUTH_TOKEN`.

These credentials match the options described in the [ghorg setup guide](https://github.com/gabrie30/ghorg/blob/master/README.md#bitbucket-setup).

Bitbucket no longer supports App Tokens as of September 9, 2025: https://support.atlassian.com/bitbucket-cloud/docs/api-tokens/

> As of September 9, 2025, app passwords can no longer be created. Use API tokens with scopes instead. All existing app passwords will be disabled on June 9, 2026. Migrate any integrations before then to avoid disruptions.

### Self-hosted Bitbucket Server

Use `--api-url` to point Kingfisher at your server's REST endpoint, for example `https://bitbucket.example.com/rest/api/1.0/`. Provide credentials with `KF_BITBUCKET_USERNAME` plus either `KF_BITBUCKET_TOKEN` or `KF_BITBUCKET_PASSWORD`, and pass `--tls-mode=off` (or the legacy `--ignore-certs`) when connecting to HTTP or otherwise insecure instances.

```bash
KF_BITBUCKET_USERNAME="scanner" KF_BITBUCKET_TOKEN="$BITBUCKET_TOKEN" \
  kingfisher scan bitbucket --project SEC \
  --api-url https://bitbucket.example.com/rest/api/1.0/
```

Kingfisher prefers the HTTP/HTTPS clone link returned by the Server API, including links labeled
`http` whose URL uses HTTPS. This allows token- or password-authenticated HTTPS cloning without
requiring an SSH key when the API also returns an SSH clone link.

---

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

`--include-comments` writes and scans per-issue `comments.json` artifacts.  
`--include-changelog` writes and scans per-issue `changelog.json` artifacts.  
`--include-attachments` downloads the files attached to each issue into a per-issue `attachments/` folder and scans their content, including archives, Office documents and PDFs that Kingfisher unpacks. Files larger than `--max-file-size` are skipped, and so are files whose extension is skipped (`--skip-file-extension`, or `filters.skip_file_extensions` in a config file), which are not downloaded at all. Jira Cloud serves attachments through a redirect to its media service; Kingfisher requests the file directly, so your credentials stay with Jira. An attachment that cannot be downloaded, such as a restricted one, is skipped with a warning, and the 30-second timeout applies to each read rather than to the whole file.  
`--include-project-properties` also scans the properties that apps store on the project of each matching issue (`/project/{key}/properties`), where some keep their configuration and credentials. They are written to `<PROJECT>/project-properties.json`, and findings link to the project. It costs one request per project plus one per property, with a few in flight at a time; a project whose properties cannot be read is skipped with a warning.

Rich-text fields (description, comments, environment, worklog comments and custom fields) are flattened to plain text, so a secret split across formatted runs is matched. The attributes that flattening drops, such as the URLs of links, cards and mentions, are written to `<ISSUE>/rich-text-attributes.json` and scanned too; the file only exists for issues that have some.

In the JSON report the `path` of a Jira or Confluence finding is the link to the issue or page. When the match is in a downloaded file, `finding.source_file` also gives that file's path inside the download folder, for example `jira_issues/ABC-1/attachments/12-logs.zip!inner.zip!dir/app.log`; a `!` separates each archive level. The field is absent for other sources.

### Scan archived Jira projects

A JQL search returns nothing for an archived project, but its issues can still be read by key. `--walk-project KEY` (repeatable) reads `KEY-1`, `KEY-2`, and so on, and scans each issue like a search result, with all the `--include-*` options. `--jql` becomes optional; when both are given, the searched and the walked issues are scanned once each.

```bash
KF_JIRA_USER="you@example.com" KF_JIRA_TOKEN="token" kingfisher scan jira \
  --url https://your-site.atlassian.net \
  --walk-project OLDPROJ --max-issue-number 5000 --include-comments
```

Keys that do not exist, or that the account cannot see (HTTP 404 or 403), are skipped. Without `--max-issue-number` the walk stops after 300 missing keys in a row; set it when you know roughly how many issues the project has, since some projects start at a high number or have long gaps. An issue that was moved out of the project is left to its new project. `--max-results` (or `--all`) still limits the issues collected per project, and `--skip-project` skips a walk project too. Eight keys are requested at a time.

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

Add `--include-versions` to also scan the earlier versions of each matching page or blog post, since a secret removed from a page stays in its history. The current version is scanned as before and its body is not repeated, but the note the editor left with it is scanned. Comments returned by the query (`type = comment`) have their earlier versions scanned too, since an edited comment can still hold a removed secret; attachments and other results are left alone. Kingfisher reads the versions from the Confluence Cloud v2 API (`/wiki/api/v2/pages/{id}/versions`, or `footer-comments` and `inline-comments` for comments), at least one extra request per page or comment, with a few in flight at a time; findings link to the exact `pageVersion`, or to the comment for a comment version. The option is off by default and is not available for Confluence Server or Data Center, where the scan stops with an error.

A CQL query only returns current pages. Add `--status archived`, `--status trashed` and/or `--status draft` (repeatable) to also scan pages and blog posts in those states; drafts are unpublished content. They are listed through the content listing API (`/rest/api/content`) instead of searched, so `--cql` becomes optional, and `--space KEY` (repeatable) limits the listing to the chosen spaces; without it every space on the site is listed. `--max-results` applies to the CQL results and to the status listing separately. Reading archived or trashed pages requires the matching permission on the space.

A CQL search relies on Confluence's search index, which can miss a whole space: a scan of such a space reports 0 blobs although it has pages and files (compare with the space's page count in the browser). `--status current` lists the current pages and blog posts of the chosen spaces (`--space KEY`, or every space) through the Confluence Cloud v2 pages API instead (so it does not work on Server or Data Center), which does not use the index, and with `--include-attachments` also lists and downloads their attachments. A page the query already returned is not scanned twice. Comments and databases are still found only through the query.

A search that returns attachments (`--cql "type = attachment and space = DOCS"`) normally scans only their metadata. Add `--include-attachments` to also download each attachment and scan its content, including archives, Office documents and PDFs that Kingfisher unpacks. Files larger than `--max-file-size` are skipped, and so are files whose extension is skipped (`--skip-file-extension`, or `filters.skip_file_extensions` in a config file), which are not downloaded at all. On Confluence Cloud the download is redirected to Atlassian's media service; the redirect is followed without sending your credentials to it. An attachment that cannot be downloaded, such as a restricted one, is skipped with a warning, and the 30-second timeout applies to each read rather than to the whole file, so large attachments can finish. The text entered when a file was uploaded is exported with it and scanned too. To scan the comments of a space, search for them with `type = comment`; no extra option is needed.

A search that returns databases (`--cql "type = database"`) only gets their metadata, because the cells are not part of a search result. Add `--include-databases` to also fetch the fields and rows of each database and scan its text cells, once as JSON and once as plain `field: text` lines. Kingfisher reads them from the Confluence Cloud v2 API (`/wiki/api/v2/databases/{id}/fields` and `/entries`), which Atlassian marks as experimental and may change. A database that cannot be read, such as one Confluence rejects as too large, is skipped with a warning. The option is off by default.

Each page body is scanned twice: as exported (JSON that keeps the Confluence markup) and as a plain-text copy with the tags removed and entities such as `&amp;` decoded, so a secret containing `&`, `<`, quotes or backslashes is matched as it was typed. The same finding is reported once.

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

The token must be a Microsoft Graph API access token with `ChannelMessage.Read.All` (application) or `Chat.Read` (delegated) permissions. You can obtain one via Azure AD app registration or the Azure CLI:

```bash
az login
KF_TEAMS_TOKEN=$(
  az account get-access-token \
    --resource https://graph.microsoft.com \
    --query accessToken \
    -o tsv
)
kingfisher scan teams "secret OR password"
```

**Note:** Microsoft Graph does not support personal Microsoft accounts for Teams chat operations. Teams scanning requires a **Microsoft 365 work or school account**; free/personal Teams accounts are not supported by the Graph API.

---

## TLS Certificate Validation

Repository HTTPS cloning and updates use native Rustls with platform certificate
trust, independently of the validation-only `--tls-mode` flag. For private CA and
proxy settings, see [native Git transport options](../usage/advanced.md#notable-scan-options).

Kingfisher validates TLS certificates when connecting to endpoints during secret validation (database connections, API calls, JWKS fetching, etc.). The `--tls-mode` flag controls this behavior:

| Mode | Description |
| ---- | ----------- |
| `strict` | **Default.** Full WebPKI certificate validation: trusted CA chain, hostname match, certificate not expired. |
| `lax` | Accept self-signed or unknown CA certificates for rules that opt into it. Still enforces TLS 1.2+. Useful for database connections using self-signed certs or private CAs (e.g., Amazon RDS). |
| `off` | Disable all certificate validation. Use with extreme caution. |

### When to use `--tls-mode=lax`

The `lax` mode is designed for environments where:

- **Database connections** use self-signed certificates (common for PostgreSQL, MySQL, MongoDB)
- **Private CAs** are used (e.g., Amazon RDS uses an Amazon-issued CA that may not be in your system trust store)
- **Internal services** have certificates not signed by public CAs

Rules must opt into lax TLS by declaring `tls_mode: lax` in their definition. When you pass `--tls-mode=lax`, only rules with this declaration will use relaxed certificate validation. SaaS API validators (GitHub, Slack, AWS, etc.) always use strict validation regardless of this flag.

HTTPS credential URIs also always use strict certificate validation because Kingfisher sends the
embedded username and password after the endpoint issues a Basic Auth challenge. The `lax` and
`off` modes still apply to supported database credential URIs.

### Examples

```bash
# Default: strict TLS everywhere
kingfisher scan ./repo

# Lax TLS for database connection rules (Postgres, MySQL, MongoDB, JDBC, JWT)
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

After each scan, Kingfisher displays a summary with validation statistics:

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
| **Failed Validations** | Findings classified as `Inactive Credential`: the provider authoritatively rejected the credential. |
| **Skipped Validations** | Findings classified as `Validation Skipped` or `Canary Token (Skipped)`, plus assumed-valid and locally-derived findings unless `--validation-filter actionable` is used. |

These summary counters do not cover every validation status. In particular,
`Inconclusive Validation` and `Not Attempted` remain visible on individual findings but do not
have separate summary counters.

### Finding Validation Statuses

 The ` |Validation......: ` line on a finding describes the semantic validation result:

| Finding status | Machine-readable outcome | Meaning |
| -------------- | ------------------------ | ------- |
| **Active Credential** | `verified_active` | A live or cryptographic validator proved that the credential is usable. |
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

This distinction helps you understand validation coverage: **Failed Validations** represent
authoritative provider rejections, while **Skipped Validations** indicate that validation could
not be attempted and may need additional context.

---

## Environment Variables

| Variable          | Purpose                      |
| ----------------- | ---------------------------- |
| `KF_GITHUB_TOKEN` | GitHub personal access token or pre-minted App installation token |
| `KF_GITHUB_MAX_RETRY_WAIT_SECS` | Total retry waiting per GitHub discovery/artifact API read, in seconds (default: `120`; `0` disables positive-delay waits) |
| `KF_GITHUB_APP_ID` | GitHub App ID used to mint installation tokens |
| `KF_GITHUB_APP_INSTALLATION_ID` | GitHub App installation ID |
| `KF_GITHUB_APP_PRIVATE_KEY` | GitHub App RSA private key as PEM content |
| `KF_GITHUB_APP_PRIVATE_KEY_PATH` | Expandable path to a GitHub App RSA private key PEM file (alternative to `KF_GITHUB_APP_PRIVATE_KEY`) |
| `KF_GITLAB_TOKEN` | GitLab Personal Access Token |
| `KF_GITEA_TOKEN` | Gitea Personal Access Token |
| `KF_GITEA_USERNAME` | Username for private Gitea clones (used with `KF_GITEA_TOKEN`) |
| `KF_AZURE_TOKEN` / `KF_AZURE_PAT` | Azure Repos Personal Access Token |
| `KF_AZURE_USERNAME` | Username to use with Azure Repos PATs (defaults to `pat` when unset) |
| `KF_AZURE_STORAGE_SAS` | Azure Blob SAS query string with read/list permission |
| `KF_AZURE_STORAGE_KEY` | Azure Storage base64 account key |
| `KF_AZURE_STORAGE_ACCOUNT` | Signing account for Blob account keys on custom endpoints or emulators |
| `KF_AZURE_STORAGE_TOKEN` | Microsoft Entra bearer access token for the Storage resource |
| `KF_BITBUCKET_TOKEN` | Bitbucket Cloud workspace API token or Bitbucket Server PAT |
| `KF_BITBUCKET_USERNAME` | Optional Bitbucket username for legacy app passwords or server tokens |
| `KF_BITBUCKET_APP_PASSWORD` | Legacy Bitbucket app password (deprecated September 9, 2025; disabled June 9, 2026) |
| `KF_BITBUCKET_OAUTH_TOKEN` | Bitbucket OAuth or PAT token |
| `KF_HUGGINGFACE_TOKEN` | Hugging Face access token for API enumeration and git cloning |
| `KF_HUGGINGFACE_USERNAME` | Optional username for Hugging Face git operations (defaults to `hf_user`) |
| `KF_JIRA_TOKEN`   | Jira API token               |
| `KF_JIRA_USER`    | Jira account email; required with `KF_JIRA_TOKEN` for Jira Cloud API tokens |
| `KF_CONFLUENCE_TOKEN` | Confluence API token      |
| `KF_CONFLUENCE_USER` | Confluence account email; required with `KF_CONFLUENCE_TOKEN` for Confluence Cloud API tokens |
| `KF_SLACK_TOKEN`  | Slack API token              |
| `KF_TEAMS_TOKEN`  | Microsoft Graph API token for Teams message search |
| `KF_DOCKER_TOKEN` | Docker registry token (`user:pass` or bearer token). If unset, credentials from the Docker keychain are used |
| `KF_AWS_KEY`, `KF_AWS_SECRET`, and `KF_AWS_SESSION_TOKEN` | AWS credentials for S3 bucket scanning. Session token is optional, for temporary credentials |

Set them temporarily per command:

```bash
KF_GITLAB_TOKEN="glpat-…" kingfisher scan gitlab --group my-group
```

Or export for the session:

```bash
export KF_GITLAB_TOKEN="glpat-…"
```

To authenticate Jira requests:

```bash
export KF_JIRA_TOKEN="token"
# Jira Cloud API tokens also require the account email.
export KF_JIRA_USER="user@example.com"
```

To authenticate Confluence requests:

```bash
export KF_CONFLUENCE_TOKEN="token"
# Confluence Cloud API tokens also require the account email.
export KF_CONFLUENCE_USER="user@example.com"
```

_If no token is provided Kingfisher still works for public repositories._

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

Finding exit codes (`0`, `200`, `205`) reflect visible matches. Best-effort
scanning can continue after a repository enumeration or read error and return one
of these codes with partial coverage. Automated workflows should also inspect
`audit.summary.scan_partial`, `audit.summary.scan_failed`, and repository statuses
in structured reports, or use the [repository audit log](../features/repository-audit.md), when
complete coverage is required.

Input discovery can return exit code `3` when, for example, a GitHub user has no
matching repositories or all discovered repositories are excluded. Orchestrators
can use this code without matching the `No inputs to scan` error message. This
condition stops before a scan report is produced.
