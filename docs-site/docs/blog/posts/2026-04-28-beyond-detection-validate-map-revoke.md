---
date: 2026-04-28
title: "Beyond Detection: Live Validation, Blast Radius, and One-Command Revocation"
description: >
  Detection alone is noise. Kingfisher answers the three questions that
  actually matter when a secret leaks — is it live, what does it reach,
  and can we revoke it now — across AWS, GCP, GitHub, GitLab, Slack,
  and dozens of other providers.
categories:
  - Features
tags:
  - validation
  - blast-radius
  - revocation
  - secret-scanning
---

# Beyond Detection: Live Validation, Blast Radius, and One-Command Revocation

A regex hit is the easy part. Any scanner can tell you that a string looks
like an AWS access key or a GitHub token. The harder question is what to do
next, and that is usually what turns a scan result into either a routine
cleanup task or a real incident.

Kingfisher answers the three questions that actually matter:

1. **Is this credential alive right now?**
2. **What can it reach?**
3. **Can we revoke it from here?**

<!-- more -->

## 1. Live validation

Scans validate supported findings by default. Only `verified_active` means
the validator confirmed an active credential. Network errors and missing
context can leave results [inconclusive or skipped](../../usage/basic-scanning.md#finding-validation-statuses).

Run validation only for accounts you are authorized to check. To disable it,
add `--no-validate`.

```bash
kingfisher scan github --organization my-org --redact --view-report
```

Or you can run it standalone when you've already pulled a suspicious value
out of a paste, a log, or a customer ticket:

```bash
# Hit GitHub's user API to confirm the token works
kingfisher validate --rule github-pat "$GITHUB_TOKEN"

# AWS needs both halves of the keypair
kingfisher validate --rule aws-access-token \
  --var AWS_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY" \
  "$AWS_ACCESS_KEY_ID"

# A GCP service account JSON, straight from the file
kingfisher validate --rule gcp-service-account "$(cat service-account.json)"

# A Postgres connection URI — does it actually authenticate?
kingfisher validate --rule generic-credential-uri "$POSTGRES_URI"
```

Many built-ins use Betterleaks validation expressions. Custom rules can also
define HTTP, gRPC or typed validators in [Kingfisher YAML](../../rules/overview.md).

## 2. Blast radius mapping — what does this token actually reach?

Use `--blast-radius` (alias `--access-map`) with authorization to collect
additional evidence about supported credentials. Mapping can reveal identities,
permissions and resources. Review [coverage limits](../../features/blast-radius.md#risk-and-coverage)
alongside the results.

```bash
kingfisher scan github --organization my-org \
  --blast-radius --redact --format json --output findings.json
```

JSON stores mappings in the top-level `access_map` array. Its
`finding_fingerprints` lists link identities to findings.

You can also run it standalone — useful when triaging a single credential
you've fished out of a paste or a customer report:

```bash
# What does this AWS keypair actually own?
kingfisher blast-radius aws ./aws.json --format json > aws.blast-radius.json

# Same for a GitHub token
kingfisher blast-radius github ./github.token --format json > github.blast-radius.json

# Or a GCP service account
kingfisher blast-radius gcp ./service-account.json --format json > gcp.blast-radius.json
```

Open the scan report with `kingfisher view findings.json` to explore the
interactive map. Use `--format html` for a standalone audit document.

## 3. Revocation — revoke the token from where you found it

Supported built-in rules can use imported Betterleaks `revoke` expressions
or reviewed Kingfisher actions. The reviewed action takes precedence when
both exist. Custom YAML rules can also define [revocation](../../features/revocation.md).

Confirm the affected workload and obtain authorization first. This example
reads one GitHub PAT from standard input.

```bash
kingfisher revoke --rule github-pat -
```

GitHub can accept a report before revocation is complete. Verify the outcome
with the provider. A scan or validation never invokes revocation automatically.

## The combined workflow

Use `jq` to select verified-active findings with a recorded mapping, then
inspect the original report. A mapping alone does not establish high risk.

```bash
jq '[.access_map[]?.finding_fingerprints[]?] as $mapped
    | [.findings[]
       | select(.finding.validation.outcome == "verified_active")
       | select(.finding.fingerprint as $id | $mapped | index($id) != null)
       | {rule: .rule.id, path: .finding.path, line: .finding.line}]' findings.json
kingfisher view findings.json
```

Follow the [defender workflow](../../usage/defender-workflow.md) for containment,
cleanup and verification.
