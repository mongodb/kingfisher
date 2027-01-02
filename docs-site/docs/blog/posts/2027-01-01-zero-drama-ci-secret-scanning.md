---
date: 2027-01-01
slug: zero-drama-ci-secret-scanning
title: "Zero-Drama Secret Scanning in CI: Baselines, Diffs, and Audit Logs"
description: >
  A reusable four-phase playbook for rolling out Kingfisher on messy legacy
  repositories without drowning developers in old findings—using kingfisher.yaml,
  repository-aware baselines, PR commit-range gates, kingfisher diff, and
  repository audit logs.
categories:
  - Tutorials
tags:
  - ci-cd
  - baselines
  - diff
  - audit-log
  - config
  - pre-commit
---

# Zero-Drama Secret Scanning in CI: Baselines, Diffs, and Audit Logs

Picture a classic Monday morning in AppSec.

You just got buy-in to turn on secret scanning for your company's ten-year-old
flagship monorepo. You add a CI step, push the workflow, and sit back feeling
productive. Ten minutes later, every single pull request in the company is red.
The scanner dutifully unearthed 340 historical findings—half of them test
fixtures, a quarter of them rotated years ago, and one starring a dead sandbox
key committed by an intern who graduated in 2019.

By lunchtime, half the engineering org has rediscovered `git commit --no-verify`
and the other half has opened an urgent ticket titled *"Temporarily disable
secret scanning."*

You don't have to choose between blinding your scanner and breaking developer
trust. Here is a calm, copy-pasteable rollout pattern built around four
Kingfisher features that fit together like Lego bricks: **`kingfisher.yaml`**,
**repository-aware v2 baselines**, **`kingfisher diff`**, and **repository
audit logs**.

<!-- more -->

## Phase 1: Put shared policy in `kingfisher.yaml`

Half the friction in early secret-scanning rollouts comes from drift: laptops
run one set of flags, pull-request checks run another, and nightly jobs run a
third. When a developer hears *"CI failed on a secret"* and can't reproduce it
locally, nobody has a good day.

Start by generating a shared policy file straight from the flags you want
everyone to use:

```bash
kingfisher config init \
  --confidence medium \
  --redact \
  --exclude-vendor \
  --exclude 'testdata/**' \
  --skip-word EXAMPLE \
  --format json \
  --output ./kingfisher-report.json \
  --out kingfisher.yaml
```

A couple of thoughtful design choices keep `kingfisher.yaml` predictable:

- **No surprise auto-discovery.** Kingfisher never silently loads a random
  `kingfisher.yaml` it happens to stumble across in an untrusted repository.
  You opt in explicitly with `--config ./kingfisher.yaml`.
- **Clean precedence.** `CLI flag > environment variable > kingfisher.yaml > built-in default`.
  Scalar flags override config values; list flags (like `--exclude` or
  `--skip-word`) combine additively.
- **Dry-run before scanning.** Pass `--preview` to see the exact merged
  configuration, exclusions, and rule count before touching a single blob:

```bash
kingfisher scan . --config ./kingfisher.yaml --preview
```

Commit `kingfisher.yaml` to the repository (or to your central security-config
repo), keeping real tokens and webhook URLs strictly in your CI secret store.

## Phase 2: Freeze legacy debt with a v2 baseline, gate everything new

Before you turn on blocking checks, capture the existing backlog so new work
isn't held hostage by 2019's mistakes—while still tracking that backlog for
remediation.

```bash
kingfisher scan . \
  --config ./kingfisher.yaml \
  --confidence low \
  --manage-baseline \
  --baseline-file ./kingfisher-baseline.yml
```

Kingfisher's **baseline format version 2** is repository-aware. Every entry is
scoped to a canonical repository ID derived from `remote.origin.url` (such as
`git://github.com/acme/payments`), with `first_seen_at` and `last_updated_at`
timestamps that stay untouched when nothing changes—meaning zero noisy Git
diffs on clean runs.

Even better, one baseline file can safely span an entire GitHub organization,
GitLab group, or Bitbucket project: accepting a legacy fixture in `payments`
never suppresses that same fingerprint if it pops up in `orders`.

Now wire two fast, low-friction developer gates:

### 1. Pre-commit: catch mistakes before the commit exists

On developer machines, scan only what is staged in the Git index against the
shared config and baseline:

```bash
kingfisher scan . \
  --staged \
  --no-validate \
  --config ./kingfisher.yaml \
  --baseline-file ./kingfisher-baseline.yml
```

Because Kingfisher compiles its pure-Rust SIMD gate in milliseconds and reads
the Git index natively without spawning `git`, `--staged` finishes before the
developer's fingers leave the keyboard.

### 2. Pull requests: scan the commit range and fail on clear exit codes

In CI, inspect every commit introduced on the pull-request branch since
`origin/main`—including secrets added in commit 1 and hurriedly "deleted" in
commit 2—using `--since-commit` and `--branch`:

```bash
status=0
kingfisher scan . \
  --since-commit origin/main \
  --branch "$CI_BRANCH" \
  --config ./kingfisher.yaml \
  --baseline-file ./kingfisher-baseline.yml \
  --validation-filter active \
  --format sarif \
  --output pr-findings.sarif || status=$?

case "$status" in
  0)   echo "Clean: no new active secrets." ;;
  205) echo "Blocked: active credential found in this PR." >&2; exit 1 ;;
  200) echo "Warning: unvalidated finding discovered." ;;
  *)   echo "Scanner error (exit $status)." >&2; exit "$status" ;;
esac
```

Kingfisher's exit codes make graduated enforcement effortless:

| Exit code | Meaning | Typical CI action |
| ---: | --- | --- |
| `0` | No visible findings | Pass |
| `200` | Visible findings discovered (not confirmed active) | Comment / warn during rollout, or fail once tuned |
| `205` | Visible **validated active** credentials discovered | Block merge immediately |
| `1` | Fatal scan or runtime error | Alert platform/security team |
| `3` | No inputs discovered to scan | Check workflow checkout/selector |

During week one, blocking only on exit `205` (confirmed live credentials) with
`--validation-filter active`—or `--validation-filter actionable` to also catch
high-confidence keys without live endpoints like PEM private keys—builds
immediate trust. Nobody argues with a blocked PR when the scanner proves the
leaked key actually authenticates right now.

> **Tip for scheduled sweeps:** For an hourly or nightly job across *all*
> branches without tracking commit SHAs by hand, swap `--since-commit` for
> `--since-hours 24`. Kingfisher pins one inclusive 24-hour window at scan start
> and scans every qualifying commit across all local refs and `HEAD`.

## Phase 3: Track real progress with `kingfisher diff`

Baselines stop the bleeding, but leadership (and your own sanity) eventually
wants to know whether the legacy backlog is shrinking—and whether a key you
thought was gone quietly came back in a bad rebase.

That is what `kingfisher diff` was built for. Save periodic full scans outside
the repository (pass `--no-dedup` so every file location stays visible):

```bash
# Week 1 snapshot
kingfisher scan . --no-dedup --redact \
  --config ./kingfisher.yaml \
  --format json --output /var/scans/week-01.json

# Week 2 snapshot
kingfisher scan . --no-dedup --redact \
  --config ./kingfisher.yaml \
  --format json --output /var/scans/week-02.json

# Compare completely offline (never re-runs validation or commands)
kingfisher diff /var/scans/week-01.json /var/scans/week-02.json \
  --format json --output /var/scans/diff-week-02.json
```

Next week, pass the *previous diff file* as the first argument to carry history
forward:

```bash
kingfisher diff /var/scans/diff-week-02.json /var/scans/week-03.json \
  --format json --output /var/scans/diff-week-03.json
```

Instead of raw finding counts that hide churn, `kingfisher diff` classifies every
occurrence into five crisp states:

| Change | What it tells a defender |
| --- | --- |
| **New** | First time this occurrence appeared (`new_rule` flags findings caused by a newly enabled rule, so you don't blame developers for a rule-pack update). |
| **Known** | Still present from earlier scans—and flagged `newly_active` if a previously inactive or unvalidated secret suddenly tested active. |
| **Resolved** | Gone in a comparable scan with completed repository coverage. *(Remember: absence from Git proves removal, not revocation—always rotate first.)* |
| **Reintroduced** | Previously resolved, then came back (hello, force-pushed zombie branch). |
| **Unconfirmed** | Missing from the latest scan, but incomplete coverage or changed filters prevent declaring it resolved. |

Want to triage only the delta in your browser? Open the diff file straight in
Kingfisher's local viewer:

```bash
kingfisher view /var/scans/diff-week-03.json
```

Filter to **New** or **Reintroduced**, and your weekly secret-hygiene review
takes five minutes instead of an afternoon.

## Phase 4: Prove every repo was actually scanned with `--audit-log`

Here is the compliance question that catches almost every homegrown scanning
pipeline off guard:

> *"Your nightly org scan exited `0`. How do you know `billing-api` was
> actually scanned and didn't silently fail to clone or time out halfway
> through?"*

In best-effort multi-repository scans, finding exit codes (`0`, `200`, `205`)
reflect visible findings—not whether every single repository finished cleanly.
Add `--audit-log` to record every repository's discovery, fetch, scan phase,
pinned **Tip SHA**, and exact Git coverage scope as flushed JSON Lines:

```bash
KF_GITHUB_TOKEN="$GITHUB_TOKEN" kingfisher scan github \
  --organization acme \
  --config ./kingfisher.yaml \
  --audit-log /var/scans/acme-audit.jsonl \
  --format html \
  --output /var/scans/acme-report.html
```

Because each lifecycle transition (`repository_discovered`,
`repository_fetch_failed`, `repository_scan_completed`,
`repository_scan_partial`, `run_completed`) flushes immediately, you still have
forensic coverage evidence even if a runner gets `SIGKILL`ed mid-sweep. Two
`jq` queries turn that log into an instant reliability check in CI:

```bash
# 1. Any repository that failed to clone or fetch?
jq -c 'select(.event == "repository_fetch_failed") | .repository' \
  /var/scans/acme-audit.jsonl

# 2. Any repository whose scan started but never emitted a terminal event?
jq -nr '
  reduce inputs as $row ({};
    if $row.event == "repository_scan_started" then .[$row.repository.key] = true
    elif ($row.event | test("^repository_scan_(completed|partial|failed)$"))
    then del(.[$row.repository.key])
    else . end)
  | keys[]' /var/scans/acme-audit.jsonl
```

The standalone HTML report—and native JSON, JSONL, or SARIF opened in
`kingfisher view`—renders a **Repository Coverage** tab directly from the same
audit manifest, complete with each repository's pinned Tip SHA and scan scope
(`branch_history`, `commit_range`, `commit_time_range`, `staged_tree_diff`, and
more).

## The whole pattern on one sticky note

1. **Standardize once:** `kingfisher config init` → commit `kingfisher.yaml` →
   check with `--preview`.
2. **Stop new leaks immediately:** `--manage-baseline` for legacy debt,
   `--staged` locally, `--since-commit` + exit `205` on PRs.
3. **Shrink the backlog visibly:** weekly `kingfisher diff` chains +
   `kingfisher view`.
4. **Prove coverage:** `--audit-log` on every org-wide sweep so silent skips
   never pass as clean runs.

For the full reference on each piece, see
[Project Configuration](../../usage/configuration.md),
[Baseline Management](../../usage/baseline.md),
[Comparing Reports](../../usage/basic-scanning.md#compare-reports),
[Repository Scan Audit Log](../../features/repository-audit.md), and the
[Deployment Guide](../../usage/deployment.md).
