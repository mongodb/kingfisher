---
title: "Alert Webhooks"
description: "Send scan summaries and finding details to Slack, Teams, Discord, Mattermost, Google Chat, or any HTTPS webhook."
---

# Alert Webhooks

Kingfisher can POST a scan summary (and optionally per-finding details) to one
or more webhooks when a scan completes — Slack, Microsoft Teams, Discord,
Mattermost, Google Chat, or any HTTPS endpoint that accepts a JSON POST.

Delivery is best-effort. A failed POST logs a warning and leaves the scan exit
code unchanged.

**Use `--redact` for scans that send or preview generic JSON alerts.** Hiding the
snippet alone can leave credentials in generated commands, supporting captures
and validation responses. `--alert-dry-run` suppresses delivery but still logs
the payload. It does not disable live credential validation.

## Quick start

```bash
# Slack incoming webhook (format inferred from the URL host).
kingfisher scan ./repo --redact \
  --alert-webhook "$SLACK_SECURITY_WEBHOOK"

# Teams + a generic webhook in one run.
kingfisher scan ./repo --redact \
  --alert-webhook "$TEAMS_WEBHOOK" \
  --alert-webhook "https://siem.example.com/ingest"

# Discord webhook (auto-detected from discord.com).
kingfisher scan ./repo --redact --alert-webhook "$DISCORD_SECURITY_WEBHOOK"

# Mattermost (self-hosted — format must be specified explicitly).
kingfisher scan ./repo --redact \
  --alert-webhook "https://mattermost.example.com/hooks/abc123" \
  --alert-format mattermost
```

The CLI infers formats from the following hosts and their subdomains.

| Host pattern                          | Inferred format |
|---------------------------------------|-----------------|
| `slack.com`                           | `slack`         |
| `office.com` / `webhook.office.net`   | `teams`         |
| `discord.com` / `discordapp.com`      | `discord`       |
| `chat.googleapis.com`                 | `googlechat`    |
| anything else                         | `generic`       |

`--alert-format` sets the format for **every** CLI webhook. For mixed destinations,
omit it to infer formats separately, or use [per-webhook YAML](#configuring-via-kingfisheryaml).
Mattermost requires an explicit format.

## Flags

| Flag | Default | Notes |
|------|---------|-------|
| `--alert-webhook URL` | *(none, repeatable)* | Destination URL; pass once per webhook. |
| `--alert-format slack\|teams\|generic\|discord\|mattermost\|googlechat` | inferred | Payload shape. |
| `--alert-on findings\|always` | `findings` | `always` posts even on a clean run. |
| `--alert-min-confidence low\|medium\|high` | `medium` | Per-webhook threshold. See the current limitation below. |
| `--alert-include-secret` | off | Include snippets. Chat formats can truncate them. Generic JSON can include the entire snippet. |
| `--alert-report-url URL` | *(none)* | Pivot link rendered in every payload — typically a CI run URL or report-artifact URL. Reads `KINGFISHER_ALERT_REPORT_URL` env var as a fallback. |
| `--alert-detail summary\|detail\|auto` | `auto` | How much per-finding detail to render. `auto` switches to `summary` once the per-sink filtered finding count exceeds 25. |
| `--alert-finding-filter all\|exclude-inactive\|only-active\|access-map-only` | `all` | Restrict which findings a sink reports, on top of `--alert-min-confidence`. See [Finding filters](#finding-filters) below. |
| `--alert-prevent-empty` | off | Skip a webhook when its filters leave no findings. `--alert-on always` still sends a heartbeat. |
| `--alert-dry-run` | off | Log the payload without sending it. Ignores `--alert-include-secret`. Use `--redact` as well for generic JSON. |

Logs retain the destination scheme, host and port while hiding webhook paths
and query strings. Supply real URLs from CI secrets or a protected config file.

## Finding filters

**Confidence limitation in 2.23.0.** The alert filter treats lowercase scan
confidence values as medium. Setting `--alert-min-confidence high` can drop
even high-confidence findings. To restrict the whole scan to high-confidence
rules, use `--confidence high` and leave the alert threshold at its default.
Check the result with `--redact --alert-dry-run` before enabling delivery.

`--alert-finding-filter` narrows which findings a sink is allowed to report,
independent of confidence:

- **`all`** (default) — no filtering by validation status or access-map result.
- **`exclude-inactive`** — drop findings a validator authoritatively rejected
  (`Inactive Credential`); keep active findings plus every inconclusive
  outcome (assumed-valid, inconclusive, skipped, not attempted).
- **`only-active`** — keep only live-validated `Active Credential` findings.
  This deliberately excludes `Assumed Valid (Not Live-Validated)`, which was
  never confirmed against the provider — use `exclude-inactive` if you want
  assumed-valid findings to page you too.
- **`access-map-only`** — require both a verified-active finding and a
  successful matching `--blast-radius` result. A mapping alone is insufficient.
  Without `--blast-radius`, this filter matches nothing and logs a warning.
  Use `--alert-prevent-empty` to skip empty notifications.

Every summary count in a payload (total/active/inactive/unknown, and
`impacted_resources` when access-map data is available) reflects that sink's
own filtered results, not the whole scan — a sink with `--alert-finding-filter
only-active` never shows a header count that includes inactive findings it
didn't list.

```bash
# Page only on findings with confirmed cloud impact.
kingfisher scan ./repo --redact --blast-radius \
  --alert-webhook "$SLACK_SECURITY_WEBHOOK" \
  --alert-finding-filter access-map-only \
  --alert-prevent-empty

# Preview what a filter change would send, without touching the real webhook.
kingfisher scan ./repo --redact \
  --alert-webhook "$SLACK_SECURITY_WEBHOOK" \
  --alert-finding-filter only-active \
  --alert-dry-run
```

## Detail modes

`--alert-detail` controls how many findings each webhook receives.

- **`detail`** includes up to 10 findings in chat or 200 in generic JSON.
- **`summary`** omits individual findings.
- **`auto`** (default) uses `detail` for up to 25 filtered findings per webhook
  and `summary` above that threshold.

Pair `summary` (or `auto` at scale) with `--alert-report-url` so the operator
has a one-click pivot to the full report:

```bash
kingfisher scan ./repo --redact \
  --alert-webhook "$SLACK_SECURITY_WEBHOOK" \
  --alert-report-url "$GITHUB_RUN_URL" \
  --alert-detail auto \
  --format json --output ./kingfisher-report.json
```

## Per-finding fingerprints

A detail record’s [fingerprint](../features/fingerprints.md) matches the baseline
`fingerprint` and SARIF `partialFingerprints.fingerprint`. Keep this decimal
value as a string. Include repository and path when tracking individual
locations across runs.

## Payload shapes

### Slack (Block Kit)

A header line, a "Top rules" section, an optional findings block (capped at 10
entries), and a context line with the Kingfisher version. Theme colour cues are
applied via the message structure itself.

### Microsoft Teams (MessageCard)

A coloured card — green if clean, amber if findings without active validation,
red if any active. Facts list active/inactive/unknown counts and the top rules.

### Generic JSON

```json
{
  "schema_version": "1",
  "kingfisher_version": "2.23.0",
  "summary": {
    "total": 3,
    "active": 1,
    "inactive": 1,
    "unknown": 1,
    "impacted_resources": 4,
    "unfiltered_total": 3,
    "by_rule": [{"rule_id": "betterleaks.aws-access-token", "count": 3}],
    "target": "./repo"
  },
  "findings": [],
  "findings_omitted": 3
}
```

This example uses `--alert-detail summary`. In detail mode, each entry has
the same `rule` and `finding` objects as `kingfisher scan --format json`.
Read `findings_omitted` to count filtered findings left out of the payload.

Every count in `summary` describes this sink's own filtered result set, with
one exception: `unfiltered_total` is the whole-scan finding count, present so a
consumer can tell a genuinely clean scan (`unfiltered_total == 0`) from a sink
whose filters excluded everything (`total == 0 && unfiltered_total > 0`).
`impacted_resources` is the number of resources `--blast-radius` attributed to
this sink's findings, and is `0` when access-map wasn't run.

> **Breaking change (v1.113.0):** `summary.filtered_total` was removed. It
> duplicated `summary.total`, which now always reflects the per-sink filtered
> set. Consumers reading `filtered_total` should read `total` instead, and use
> the new `unfiltered_total` if they need the whole-scan count.

`summary.target` describes the scan target requested on the command line. It supports local paths,
Git URLs, repository hosts, cloud buckets, container images, and collaboration-platform scans; a
non-path scan running with redirected stdin is not mislabeled as an internal temporary file.

### Discord (Embed)

A single embed with a color-coded sidebar — red on any verified-active credential,
amber when findings exist but none are verified active, green on a clean run.
Inline `Active`/`Inactive`/`Unknown` fields, a `Top rules` field, the
per-finding detail in the embed `description` (capped at 10 entries), and a
footer with the Kingfisher version.

### Mattermost (Slack-compatible attachments)

Renders as a single attachment with the same red/amber/green sidebar (via the
legacy Slack `attachments[].color` field). Mattermost ≥ 5.x renders this
identically; we deliberately use legacy attachments instead of Block Kit
because Block Kit support in Mattermost is partial. Findings are listed in
the attachment `text` body, capped at 10 entries.

### Google Chat (cardsV2)

A modern `cardsV2` card with a "Summary" section (`decoratedText` widgets for
active/inactive/unknown counts and a top-rules paragraph) and a "Findings"
section (capped at 10 entries). Google Chat does not expose a card-color knob
in its public webhook API, so severity is conveyed textually — the title is
prefixed with 🚨 when any verified-active credential is detected.

## Configuring via `kingfisher.yaml`

Use a protected config file for per-webhook settings. The URLs below are
placeholders. CLI and config-file webhooks are combined.

```yaml
alerts:
  webhooks:
    - url: https://hooks.slack.com/services/T0/B0/AAA
      format: slack
      on: findings
      finding_filter: only-active
      prevent_empty: true
    - url: https://outlook.office.com/webhook/XXX
      format: teams
      on: always
      min_confidence: medium
      include_secret: false
    - url: https://discord.com/api/webhooks/123/abcdef
      format: discord
      on: findings
    - url: https://mattermost.example.com/hooks/xxx
      format: mattermost      # required — never auto-inferred
      on: findings
    - url: https://chat.googleapis.com/v1/spaces/AAA/messages?key=k&token=t
      format: googlechat
      on: always
      report_url: https://github.com/org/repo/actions/runs/4242    # per-webhook pivot link
      detail: summary                                              # blue-team mode for this sink
    - url: https://hooks.slack.com/services/T0/B0/CCC
      format: slack
      on: findings
      finding_filter: access-map-only   # requires --blast-radius on the scan
      prevent_empty: true               # skip this sink when the filter leaves nothing to report
```

`report_url` and `detail` can be set globally via `--alert-report-url` and
`--alert-detail`, or overridden per-webhook in YAML. Per-webhook overrides
let you, for example, send a *summary* card with a CI link to a busy team
channel while still sending *detail* + per-finding fingerprints to a quieter
SOC channel.

See [`docs/CONFIG.md`](../usage/configuration.md) for the full config schema.
