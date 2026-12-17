---
date: 2026-04-29
title: "Scanning Postman for Leaked Secrets — Including the Ones the UI Hides"
description: >
  Scan collections, environments, mocks and monitors with Kingfisher.
  Learn what the Postman API returns and how to limit the scan scope.
categories:
  - Features
tags:
  - postman
  - secret-scanning
  - validation
  - integrations
---

# Scanning Postman for Leaked Secrets — Including the Ones the UI Hides

Kingfisher can scan Postman workspaces directly through the Postman API.
This covers resources that may never appear in a repository export.

<!-- more -->

## The leak surface inside a Postman workspace

A Postman workspace is more than a list of saved requests. Each of the
following can — and routinely does — contain hard-coded credentials:

- **Request `auth` blocks**: Bearer tokens, API keys, basic-auth passwords
  pinned directly to a request.
- **Request headers and URLs**: `Authorization`, `X-Api-Key`, signed query
  strings, pre-signed S3 URLs.
- **Request bodies**: form-encoded `client_secret`, JSON payloads with
  service account JSON pasted in.
- **Pre-request and test scripts**: JavaScript snippets that hard-code an
  AWS keypair "just for testing."
- **Saved example responses**: an example response with a real token that
  was captured when the engineer was debugging.
- **Environment variables, including the "secret" type** — see below.
- **Mocks and monitors** when you enable them.

## Masked fields in Postman responses

A value hidden in the UI can still appear in the environment JSON. For
example, Kingfisher scans the `value` below even though its type is `secret`.

```json
{
  "environment": {
    "name": "prod",
    "values": [
      {
        "key": "STRIPE_SECRET",
        "value": "sk_live_51H...",
        "type": "secret",
        "enabled": true
      }
    ]
  }
}
```

Coverage depends on what the authorized API key can read. Kingfisher cannot
inspect client-only values that are absent from the API response.

## Get an API key

1. Go to **postman.com → Settings → API keys → Generate API key**.
2. Copy the value (it starts with `PMAK-`).
3. Export it:

```bash
export KF_POSTMAN_TOKEN="PMAK-..."
```

`POSTMAN_API_KEY` also works as an alias if that's already in your shell —
Kingfisher checks both.

## Scan across workspaces

```bash
kingfisher scan postman --all --max-results 500 --redact --no-validate
```

`--all` selects the workspaces visible to the key. The default limit of
100 resources applies across the entire scan, including workspace records,
collections and environments. Workspace records are downloaded first, so a
large organization can exhaust the limit before collection downloads start.

Add `--include-mocks-monitors` to include those additional resources in
the same budget. Select individual workspaces for more predictable coverage.
The example above disables live validation. Omit `--no-validate` only when
you have permission to check discovered credentials.

## Scan a specific workspace

Pass a workspace ID or the web URL of a workspace you are authorized to scan.

```bash
# By workspace UID
kingfisher scan postman \
  --workspace 11111111-2222-3333-4444-555555555555

# Or paste the web URL — Kingfisher extracts the UID
kingfisher scan postman \
  --workspace https://www.postman.com/team-handle/workspace/abc-uid-123
```

Repeat the flag to scan multiple workspaces in one run.

## Scan a single collection or environment

For CI, you usually want to scan the specific collection that gets shared
with partners on every release, not the whole workspace:

```bash
# Single collection — useful in CI on a known-shared collection
kingfisher scan postman \
  --collection 12345678-abcd-efgh-ijkl-mnopqrstuvwx

# Single environment — useful when you suspect one env in particular
kingfisher scan postman \
  --environment 12345678-abcd-efgh-ijkl-mnopqrstuvwx
```

Both flags are repeatable.

## What a finding looks like

For downloaded resources, `finding.path` links to the Postman item. List
locations and validation outcomes without printing the captured value.

```bash
kingfisher scan postman --workspace "$WORKSPACE_ID" \
  --no-validate --redact --format json --output postman-findings.json

jq '.findings[] | {rule: .rule.id, url: .finding.path, outcome: .finding.validation.outcome}' \
  postman-findings.json
```

A detection-only scan leaves credentials unverified. See the
[defender workflow](../../usage/defender-workflow.md) for validation,
investigation and containment.

## Self-hosted and enterprise

If your team runs Postman behind a corporate proxy or uses an enterprise
endpoint, override the API URL:

```bash
KF_POSTMAN_TOKEN="PMAK-..." kingfisher scan postman --all \
  --api-url https://postman.internal.example.com/
```

Only point `--api-url` at an endpoint trusted to receive the key.
See [Postman integration](../../usage/integrations.md#postman) for
target selectors and API coverage.
