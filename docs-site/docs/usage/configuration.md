---
title: "Project Configuration (kingfisher.yaml)"
description: "Use kingfisher.yaml as project-default policy: confidence, filters, output, alerts, and global flags. Loaded only via --config FILE."
---

# Project Configuration (`kingfisher.yaml`)

Use `kingfisher.yaml` to share scan and offline redaction defaults across developer machines and CI.
Set targets and credentials at run time. The [schema](#schema) lists the settings
the CLI can load.

## Loading a config

Kingfisher does **not** auto-discover `kingfisher.yaml`. The file is loaded
only when you pass `--config FILE` explicitly:

```bash
kingfisher scan . --config ./kingfisher.yaml
```

Add [`--preview`](../usage/basic-scanning.md#preview-a-scan) to inspect the inputs, filters, rule selection,
and internal-IP grants after config and CLI options are merged.

A missing or malformed file passed to `--config` stops the command. Without
`--config`, the CLI ignores any `kingfisher.yaml` in the current directory.

## Precedence

```
CLI flag  >  environment variable  >  kingfisher.yaml  >  built-in default
```

For list-typed values both sources are concatenated, so passing
`--skip-word EXAMPLE` and listing `EXAMPLE` again in `kingfisher.yaml` is safe
but redundant. The one nuance: `rules.enabled` *replaces* the synthetic
`["all"]` default when you don't pass `--rule`, so a config that lists
`["custom"]` actually narrows the selection. `rules.disabled` is applied
after the enabled set is resolved, so `enabled: ["all"]` plus a few disabled
rule IDs means "scan with everything except these rules."

`rules.enabled` and `rules.disabled` both accept exact rule IDs and family
prefixes:

```yaml
rules:
  enabled:
    - betterleaks.github-pat   # include exact rule IDs
    - betterleaks.github-fine-grained-pat
  disabled:
    - betterleaks.openai-api-key
```

Use a prefix like `betterleaks.github` if you want to include or exclude an
entire family instead of single rules. Wildcards like `betterleaks.g*` are not
supported.

The CLI equivalents are repeated `--rule` and `--exclude-rule` flags, for
example `kingfisher scan ./repo --rule betterleaks.github-pat --rule
betterleaks.github-fine-grained-pat --exclude-rule betterleaks.openai-api-key`.

## Offline redaction

To share replacement, stats, or rule settings across saved logs and live pipes, save this
as `logs.yaml`. Omit the `rules` section for the same broad default coverage.

```yaml
rules:
  enabled: [all]
redact:
  mode: stream
  jobs: 0
  replacement: '[SECRET:{n}]'
  stats: true
```

```bash
kingfisher redact --config logs.yaml app.log --output app.redacted.log
./my-app 2>&1 | kingfisher redact --config logs.yaml --resilient
# Override mode for a multiline config file (up to 32 MiB)
kingfisher redact --config logs.yaml --whole secret-config.yaml --output secret-config.redacted.yaml
```

`redact` reads `rules.enabled`, `rules.disabled`, `rules.paths`, and `rules.load_builtins`
with the [same precedence as scan](#precedence). Relative rule paths start at the working
directory. A shared config can narrow coverage for both commands. Check
[which secrets stay protected](../usage/basic-scanning.md#select-redaction-rules) before reusing a scan config.

The CLI validates the whole file, then applies only rule selection and the `redact`
section. Scan confidence, filters, validation, alerts and report destinations have no
effect on redaction. Specify the input and `--output` at run time. Use `--stream` or
`--whole` to override `redact.mode`. Without a mode, both stdin and files stream line by
line; set `mode: whole` (or pass `--whole`) when you want multiline detection across an
entire file up to the 32 MiB record limit. Use `--no-base64` to override the configured
decode depth with zero.

## Path-selection policy

The shared selection options can be saved with `kingfisher config init`:

```bash
kingfisher config init --path-prefix configs/ --skip-path-prefix configs/generated/ \
  --file-extension env --skip-file-extension bak --out kingfisher.yaml
```

They map to `filters.path_prefixes`, `filters.skip_path_prefixes`,
`filters.file_extensions`, and `filters.skip_file_extensions`. All four lists
merge additively with CLI values and apply across supported named inputs,
including cloud buckets and Azure/Git repositories. Prefixes use `/` separators
for repository and filesystem paths on every platform. The per-source
`--object-cache-dir` destination is an acquisition setting, supplied on storage
scan subcommands rather than saved as shared scan policy.

## Internal IP validation policy

Set `global.enable_rule_internal_ips` to honor `allow_internal_ips: true` declarations in trusted
Kingfisher YAML rules. List exact rule IDs or shell globs in `global.enable_internal_ips_for` to
grant internal IP access directly, including for Betterleaks TOML rules. Use either setting or both.

```yaml
global:
  enable_rule_internal_ips: true
  enable_internal_ips_for:
    - 'custom.vault-*'
```

The list combines with any `--enable-internal-ips-for` patterns passed on the CLI. Patterns match
the full, case-sensitive rule ID. See the [internal IP validation options](../usage/basic-scanning.md#allow-internal-ips-for-selected-rules)
for the destination scope.

To generate a config with these settings and use it for a scan, run the following commands.

```bash
kingfisher config init --enable-rule-internal-ips \
  --enable-internal-ips-for 'custom.vault-*' --out kingfisher.yaml
kingfisher scan ./repo --config ./kingfisher.yaml
```

## End-to-end: create a config and scan with it

### Step 1 — generate the config

Generate YAML from the settings you already pass to `kingfisher scan`.
Omit `--out` to print the file to stdout. An existing output file is preserved
unless you add `--force`.

```bash
kingfisher config init \
  --confidence high \
  --redact \
  --exclude vendor/ \
  --skip-word EXAMPLE \
  --format sarif \
  --output ./kingfisher.sarif \
  --alert-detail summary \
  --out kingfisher.yaml
```

`--output` sets the report path for future scans. `--out` writes the config itself.
Keep real webhook URLs in your CI secret store and inject them at run time.

Only flags you actually supply appear in the output; clap defaults are
omitted to keep the file minimal. Scan-target inputs (paths, `--git-url`,
GitHub/GitLab/etc. user/org/group flags, S3/GCS buckets, Azure Blob containers) are stripped —
they describe *what* this run scans and don't belong in shared project
policy.

> **Important:** `config init` does **not** accept the provider-subcommand
> form. `kingfisher scan gitlab --group my-group --api-url https://...`
> cannot be pasted verbatim — `config init` has no `gitlab` subcommand,
> and `--group` / the subcommand-scoped `--api-url` are not accepted at
> the top level. Use the top-level aliases instead: `--gitlab-api-url`
> for the GitLab API root and `--github-api-url` for GHE. Target
> selectors like `--group` / `--organization` are intentionally CLI-only
> and have no config-file equivalent.

### Step 2 — run the scan, passing the config explicitly

```bash
kingfisher scan . --config ./kingfisher.yaml
```

`--config FILE` is required: there is no auto-discovery. CLI flags can
still override a scalar value for a single run.

```bash
kingfisher scan . --config ./kingfisher.yaml --confidence low
# scan.confidence: high in YAML → CLI flag wins, runs at low confidence
```

## Webhook URL policy

`alerts.webhooks[].url` (and `--alert-webhook URL`) **must use `https://`**.
Webhook URLs typically embed a secret token in the path and the alert
payload contains finding metadata, so cleartext transport is never the right
default. `http://` is allowed only when the host is a loopback address
(`localhost`, `127.0.0.0/8`, `::1`) — useful for local development against an
on-host receiver. Loopback decisions are made on the literal hostname / IP
in the URL; we do not consult DNS, so a resolver cannot trick the validator
into permitting `http://` for a remote host.

## Caveats

- **Subcommand scope.** Project config applies to `kingfisher scan` and `kingfisher redact`.
  Pass flags directly to `validate`, `revoke`, `blast-radius`, `access-map`, `view` and `rules`.
- **CLI precedence.** Explicit CLI flags (such as `--jobs N`) always override
  `kingfisher.yaml` values (`scan.jobs`).

## What is *not* config-overridable

Pass scan targets on the CLI, including local paths, Git URLs, organization
selectors, buckets, containers, images and collaboration-platform queries.
Supply provider credentials through [environment variables](../usage/integrations.md#environment-variables),
such as `KF_GITHUB_TOKEN`. Pass `--fallbacks` explicitly on each invocation
that should use rule-defined fallback environments.

## Schema

This example illustrates the available fields. Values such as `jobs`, `min_entropy` and
`validation_filter` are examples. Copy only the sections you need.

```yaml
scan:
  confidence: medium            # low | medium | high           (--confidence)
  min_entropy: 3.5              # float                          (--min-entropy)
  no_limits: false             # lift content limits; keep timeouts  (--no-limits)
  no_timeouts: false           # disable scan operation deadlines   (--no-timeouts)
  no_validate: false            # bool                           (--no-validate)
  only_valid: false             # bool                           (--only-valid)
  validation_filter: actionable # all | active | actionable      (--validation-filter)
  redact: false                 # bool                           (--redact)
  no_dedup: false               # bool                           (--no-dedup)
  turbo: false                  # bool                           (--turbo)
  no_base64: false              # bool                           (--no-base64)
  access_map: false             # bool                           (--blast-radius; alias --access-map)
  rule_stats: false             # bool                           (--rule-stats)
  jobs: 8                       # int                            (--jobs)
  git_repo_timeout: 1800        # seconds                        (--git-repo-timeout)

redact:
  mode: stream                  # stream (default) | whole       (--stream, --whole)
  replacement: '[REDACTED]'     # {n} numbers distinct secrets   (--replacement)
  resilient: false              # tolerate malformed records     (--resilient)
  confidence: low               # low | medium | high            (--confidence)
  stats: false                  # print counters to stderr       (--stats)
  jobs: 0                       # 0 = auto (up to 16), 1 = serial (--jobs, -j)
  max_record_bytes: 33554432    # 1..33554432, includes LF       (--max-record-bytes)
  max_numbered_secrets: 65536   # numbering table limit          (--max-numbered-secrets)
  max_pem_lines: 0              # 0 disables reset, omit for 256 in resilient mode
  max_decode_depth: 2           # 0..5, 0 disables Base64        (--max-decode-depth)

rules:
  enabled: ["all"]              # list, additive                 (--rule)
  disabled:                     # list, additive                 (--exclude-rule)
    - betterleaks.github-pat
  paths:                        # list, additive                 (--rules-path)
    - ./custom-rules/
  load_builtins: true           # bool                           (--load-builtins)
  cache: true                   # legacy no-op bool              (--no-rule-cache)
  cache_dir: ./.kingfisher-cache # legacy optional path          (--rule-cache-dir, KF_RULE_CACHE_DIR)

validation:
  timeout: 10                   # seconds, 0 = unlimited                (--validation-timeout)
  retries: 1                    # int, 0..=5                     (--validation-retries)
  rps: 5.0                      # float                          (--validation-rps)
  rps_per_rule:                 # map, additive                  (--validation-rps-rule)
    betterleaks.aws: 1.0
  full_response: false          # bool                           (--full-validation-response)
  max_response_length: 2048     # bytes                          (--max-validation-response-length)

filters:
  path_prefixes: []             # list, additive                 (--path-prefix)
  skip_path_prefixes: []        # list, additive                 (--skip-path-prefix)
  file_extensions: []           # list, additive                 (--file-extension)
  skip_file_extensions: []      # list, additive                 (--skip-file-extension)
  skip_words:                   # list, additive                 (--skip-word)
    - EXAMPLE
    - PLACEHOLDER
  skip_regex:                   # list, additive                 (--skip-regex)
    - '^DUMMY_[A-Z]+$'
  exclude:                      # list, additive                 (--exclude)
    - vendor/
    - "**/node_modules/**"
  exclude_vendor: false         # bool                           (--exclude-vendor)
  exclude_tests: false          # bool                           (--exclude-tests)
  max_file_size_mb: 256.0       # float                          (--max-file-size)
  no_binary: false              # bool                           (--no-binary)
  no_extract_archives: false    # bool                           (--no-extract-archives)
  extraction_depth: 2           # int, 0 = unlimited                    (--extraction-depth)
  no_inline_ignore: false       # bool                           (--no-ignore)
  no_ignore_if_contains: false  # bool                           (--no-ignore-if-contains)
  no_safe_list: false           # bool, default false            (--no-safe-list)
  ignore_expired_certs: false   # bool, default false            (--ignore-expired-certs)
  extra_ignore_comments: []     # list, additive                 (--ignore-comment)
  skip_aws_accounts: []         # list, additive                 (--skip-aws-account)
  skip_aws_account_file: null   # path                           (--skip-aws-account-file)

output:
  format: json                  # pretty|json|jsonl|bson|toon|sarif|html  (--format)
  path: ./kingfisher-report.json  # path                         (--output)

baseline:
  file: ./baseline.yaml         # path                           (--baseline-file)
  manage: false                 # bool                           (--manage-baseline)

alerts:
  defaults:                     # global defaults; per-webhook overrides still win
    format: null                # null = auto-infer              (--alert-format)
    on: findings                # findings | always              (--alert-on)
    min_confidence: medium      # low | medium | high            (--alert-min-confidence)
    include_secret: false       # bool                           (--alert-include-secret)
    report_url: null            # URL                            (--alert-report-url)
    detail: auto                # summary | detail | auto        (--alert-detail)
    finding_filter: all         # all | exclude-inactive | only-active | access-map-only  (--alert-finding-filter)
    prevent_empty: false        # bool                           (--alert-prevent-empty)
  webhooks:
    - url: https://hooks.slack.com/services/T0/B0/AAA   # required
      format: slack                                      # slack | teams | generic | discord | mattermost | googlechat
      on: findings                                       # findings | always
      min_confidence: medium                             # low | medium | high
      include_secret: false                              # default false
      report_url: https://ci.example/run/42              # optional pivot link rendered in payload
      detail: auto                                       # summary | detail | auto (default auto)
      finding_filter: all                                # all | exclude-inactive | only-active | access-map-only (default all)
      prevent_empty: false                               # skip this sink when filters leave nothing to report (default false)

global:
  tls_mode: strict              # strict | lax | off             (--tls-mode)
  allow_internal_ips: false     # bool                           (--allow-internal-ips)
  enable_rule_internal_ips: false # bool                         (--enable-rule-internal-ips)
  enable_internal_ips_for: []   # rule ID globs, additive        (--enable-internal-ips-for)
  no_update_check: false        # bool                           (--no-update-check)
  user_agent_suffix: null       # string                         (--user-agent-suffix)
  endpoints:                    # list, additive                 (--endpoint)
    - github=https://ghe.example.com/api/v3
  endpoint_config: null         # path                           (--endpoint-config)

git:
  clone_dir: null               # path                           (--git-clone-dir)
  keep_clones: false            # bool                           (--keep-clones)
  repo_clone_limit: null        # int                            (--repo-clone-limit)
  include_contributors: false   # bool                           (--include-contributors)
  github_api_url: null          # URL  GHE / self-hosted GH       (--github-api-url)
  gitlab_api_url: null          # URL  self-hosted GitLab         (--gitlab-api-url)
```

Set `filters.no_safe_list: true` to [review likely placeholders](../usage/advanced.md#review-likely-placeholders).
Kingfisher still applies `filters.skip_words` and `filters.skip_regex`. For offline
review, also set `scan.no_validate: true`.

See [alert filters](../usage/alerts.md#finding-filters) before setting a high webhook
confidence threshold.

Use either `scan.only_valid: true` or `scan.validation_filter: active` to keep
verified-active findings. `actionable` also includes assumed-valid and locally
derived findings. These count as skipped by default and successful under
`actionable`. See [validation outcomes](../usage/basic-scanning.md#finding-validation-statuses).

Unknown fields are rejected. Omit unused sections or leave them empty.

Rule cache pruning is intentionally CLI-only. Use `kingfisher rules prune-cache` for manual cleanup, or pass `--prune-rule-cache` with optional `--rule-cache-max-entries` and `--rule-cache-max-age` thresholds on scans.

## Example: CI workflow

Inject the webhook URL into the scan step from a CI secret.

```bash
# .github/workflows/secrets.yml — run step
kingfisher scan . \
  --config ./kingfisher.yaml \
  --alert-webhook "$SLACK_SECURITY_WEBHOOK"
```

The committed `kingfisher.yaml`:

```yaml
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
    - "**/__snapshots__/**"
  skip_aws_accounts:
    - "111122223333"   # skip live AWS validation for this test account
alerts:
  defaults:
    detail: summary
```

CLI webhook URLs are added to any [webhooks](../usage/alerts.md) in the config. Avoid
listing the same destination twice.
