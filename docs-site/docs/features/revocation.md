---
title: "Secret Revocation"
description: "Contain leaked credentials directly from the CLI with conservative provider-specific revocation flows."
---

# Secret Revocation

Removing a secret from a file leaves copies in history, logs, forks, and
caches. To disable the credential, use an authorized provider action. Review
the exact target and dependent workloads first. Some actions require a separate
management credential or key ID. Others only report a leak for the provider
to process.

Kingfisher ships **55 direct revocation bindings** across **603 built-in rules**.
The [capability overlay](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/imported-rules-capabilities.yml)
maps imported detector IDs to reviewed actions. These take precedence over
imported Betterleaks v2 `revoke` expressions. The [bundled provider rules](https://github.com/mongodb/kingfisher/tree/main/custom-rules/llm-providers/)
define three actions directly, for Amp legacy access tokens, Convex CLI access
tokens, and Turso platform API tokens. The [built-in catalog](../rules/builtin-rules.md)
lists validation, analysis, and revocation support by exact rule ID.

An action may cover only some formats matched by a rule. Scanning and validation
never trigger revocation. See [custom rules](#custom-rules) to define your own
action.

**Check the selector before revoking.** `--rule` can match both an ID and
related IDs that extend it with a dot or hyphen. A primary-only command can
attempt multiple matching actions. AWS and `--fallbacks` reject ambiguous
selectors. Check that the selector identifies just the intended action. For
example, the following offline command lists three GitLab PAT rules.

```sh
kingfisher rules list --rule betterleaks.gitlab-pat --format json --no-update-check
```

## Provider coverage and limits

The [provider contracts](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/revocation-sources.md#inputs-and-limits) detail
required inputs and response checks, with [first-party API and pinned SDK sources](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/revocation-sources.md#first-party-provenance).
The table highlights provider-specific requirements.

| Provider | Supported action and inputs | Limits / confirmation |
| --- | --- | --- |
| Notion | App-owned OAuth access token: `NOTION_CLIENT_ID`, `NOTION_CLIENT_SECRET`; introspect, revoke, introspect again. | Requires active before and inactive after. Internal integration tokens and PATs require manual owner action in integration settings. |
| Hugging Face | Access / organization tokens: unauthenticated credentials report. | Always 202, even for nonexistent tokens: accepted, not proof of validity or completed invalidation. Existing behavior is unchanged. |
| Vercel | Personal / integration tokens: current-token deletion. OAuth: app client ID (`VERCEL_APP_CLIENT_ID` or `NEXT_PUBLIC_VERCEL_APP_CLIENT_ID`) and `VERCEL_APP_CLIENT_SECRET`. AI Gateway: `VERCEL_OWNER_TOKEN`, `VERCEL_TEAM_ID`, `VERCEL_AI_GATEWAY_KEY_ID`, `VERCEL_AI_GATEWAY_KEY_VALUE`. | Existing personal/integration/OAuth behavior is unchanged; OAuth access-token revocation also revokes its associated refresh token. AI Gateway deletes one attested key, requires 204; masked `partialKey` is insufficient. The compromised-secret report endpoint is not used. |
| Resend | Full-access `RESEND_ADMIN_API_KEY`, `RESEND_API_KEY_ID`, `RESEND_API_KEY_VALUE`; delete one key UUID. | Sending-only credentials cannot manage keys. Requires 200, `object: api_key`, exact ID, and boolean `deleted: true`. |
| ElevenLabs | Disable the detected key with the provider's literal `api_key_name=self` selector and that same key in `xi-api-key`. | The key must permit self-disable. HTTP 200 with an empty response or a confirming JSON response establishes completion. [Disable API key](https://elevenlabs.io/docs/api-reference/api-keys/disable). |
| RubyGems | Owner/manual or authorized-partner flow only; no automatic built-in action. | Owner deletes/rotates the individual key in the account UI. Partner reporting requires an authorized signature over the exact request body, not ordinary RubyGems credentials. Never substitute an account-wide reset. |
| Twilio | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`; delete the detected `SK…` API key SID. | The detected value is an identifier, not the API-key secret. Requires 204; the binding targets US1 and needs matching regional management credentials. Does not rotate Auth Tokens. |
| GitHub | PAT / fine-grained PAT / OAuth / refresh: existing unauthenticated credentials report. App user access tokens (`ghu_`): new report action. | Existing 202 success flags mean accepted, not confirmed completion or per-token validity. New `ghu_` reports return indeterminate / `unknown` on 202. Installation tokens (`ghs_`) are unsupported and rejected before HTTP. |
| Slack | User / bot / legacy workspace tokens: existing `auth.revoke`. | Requires `ok: true` and `revoked: true`; bot revocation can deactivate the bot/remove memberships. App-level (`xapp-`) and configuration access/refresh tokens are unsupported; rotation or app deletion/uninstallation is not a substitute. Legacy bindings do not establish support for those types. |
| GCP | API key: separate `GCP_ACCESS_TOKEN`, exact full-key lookup, delete returned resource, at most one operation GET. Service-account key: existing detected-JSON-key IAM deletion. | API-key deletion needs lookup/delete IAM permissions and cloud-platform scope; requires completed, error-free operation for the exact key resource. Pending/error/unrecognized operations are unknown: inspect before retrying. Soft deletion is recoverable for 30 days. Service-account-key deletion does not delete the account or invalidate already issued short-lived credentials. |
| Anthropic | Ordinary API key: separate `ANTHROPIC_ADMIN_KEY`, `ANTHROPIC_API_KEY_ID`, `ANTHROPIC_API_KEY_VALUE`; set inactive. | Requires 200, `type: api_key`, exact ID, `status: inactive`. No documented raw-key-to-ID lookup. Admin-key revocation is unsupported and requires manual owner action. |
| OpenAI | Project / service-account-owned key: separate `OPENAI_ADMIN_KEY`, `OPENAI_PROJECT_ID`, `OPENAI_API_KEY_ID`, `OPENAI_API_KEY_VALUE`. Admin key (`sk-admin-`): same inputs except project ID; separate admin-key endpoint. | Deletes only the attested key, never the service account. Requires 200, exact ID, boolean `deleted: true`, and the project/admin deletion object type. Legacy organization keys without a known project mapping need owner intervention. |
| PostHog | The imported expression reports a personal API key to the US endpoint. It tries the EU endpoint only after a definitive no-match response from the US endpoint. | Requires HTTP 200, `found: true` and `type: personal_api_key`. An unconfirmed response yields `unknown`. |
| Cloudflare | User tokens (`betterleaks.cloudflare-api-key.1`/`.2`) self-verify via `/user/tokens/verify` and delete by ID; `cfat_` account tokens require a 32-hex `CLOUDFLARE_ACCOUNT_ID` (nearby component or `--var`) and delete via `/accounts/{id}/tokens/{token_id}`. | Requires HTTP 200 and `"success": true`; account tokens fail closed without an exact 32-hex account ID. |
| Discord webhook | `DELETE https://discord.com/api/webhooks/{id}/{token}` using the captured numeric webhook ID (or `--var DISCORD_WEBHOOK_ID`) and 68-character webhook token. | Requires HTTP 204; fails closed without a valid numeric webhook ID and 68-character token. |
| HCP Terraform | `GET /api/v2/account/details` extracts the exact `data.links["auth-token"]` path (`/api/v2/authentication-tokens/at-...`), then deletes it. | Requires HTTP 204; fails closed if the response does not expose an exact self-token path. |
| Tailscale | Extracts the `k...CNTRL` control-plane key ID from the token segments and calls `DELETE /api/v2/tailnet/-/keys/{keyId}`. | Requires HTTP 200 or 204; fails closed if the token does not contain an exact `k...CNTRL` control-plane key ID. |

Other self-revocation actions cover Aiven (`DELETE /v1/access_token/{token}`), AWS access keys,
Buildkite, crates.io, DigitalOcean (OAuth & PAT), Doppler, Dropbox (short- and long-lived tokens),
Fastly (`DELETE /tokens/self`), GitLab PAT formats, Heroku, Lichess (`DELETE /api/token`), npm,
and Twitch credentials.

### Owner-ID attestation and runtime variables

For Vercel AI Gateway, Resend, Anthropic ordinary keys, and OpenAI keys, each `*_KEY_VALUE` must equal
the **entire current secret before any HTTP request**. Supply its exact key ID and a separate,
authorized management credential, plus the project/team ID where required. This is an explicit owner
attestation, not a provider-verified lookup: obtain the full-secret-to-key-ID association from trusted
creation records. Never infer it from names, masked prefixes/suffixes, timestamps, list order, or a
neighboring user/service-account ID. Missing inputs or malformed IDs fail closed before mutation.

Expression `env.get` reads the runtime variables you supply. Pass each input
explicitly with `--var NAME=value` or through the SDK variables map. An
exported environment variable alone has no effect.

Use `-` to read the target secret from standard input in a protected terminal.
This avoids putting that secret in command arguments. Values supplied through
`--var` can still be visible in the process list. The following commands are
independent examples. Each submits a real action.

```bash
kingfisher revoke --rule gcp-api-key \
  --var "GCP_ACCESS_TOKEN=$GCP_ACCESS_TOKEN" \
  -
```

```bash
kingfisher revoke --rule github-pat -
```

```bash
kingfisher revoke --rule aws-access-token --var AKID=AKIAIOSFODNN7EXAMPLE -
```

A GitHub or Hugging Face 202 response confirms report acceptance only. Check
the provider's state before retrying an unconfirmed action.

### AWS access keys

By default, AWS revocation uses the supplied long-term access key to identify its IAM user and
deactivate itself. Kingfisher resolves the caller with STS and sends the IAM username explicitly,
making IAM resource evaluation unambiguous. AWS permits self-management requests to omit the user
name, and supplying it does not grant permission: the target key still needs
`iam:UpdateAccessKey`. Temporary `ASIA` credentials cannot be revoked through the IAM access-key
APIs and are rejected before mutation.

For an incident-response principal with permission to manage the target user's keys, opt in to a
named profile and identify the target user:

```bash
kingfisher revoke --rule aws-access-token \
  --var AKID=AKIAIOSFODNN7EXAMPLE \
  --aws-profile incident-response \
  --aws-user-name srv-example \
  --aws-action deactivate \
  -
```

Use `--aws-use-default-credentials` instead of `--aws-profile` to opt in to the AWS SDK default
credential chain, such as an instance, container, or workload role. Kingfisher never falls back to
ambient AWS credentials implicitly. `--aws-action deactivate` is the default and is reversible;
`--aws-action delete` is irreversible and must be selected explicitly.

The responder configuration's resolved region is preserved. Use `--aws-region` to select a different
region explicitly; this is required for self-revocation in AWS GovCloud or China partitions. The
CLI timeout applies to each AWS request. In configurable HTTP revocation,
`--retries` applies to read-only lookups that return HTTP 429 and to the
validation phase with `--fallbacks`. Custom HTTP mutations are never retried.
A 429 after submission leaves the outcome unknown because the provider may
already have applied the mutation.
HTTP failure messages expose safe error categories without rendered URLs or credentials.
STS identity lookups have bounded read retries. IAM mutations retry only definitive
throttling responses, with at most three attempts; ambiguous failures are not retried.

AWS permission failures are not repaired by retrying the same request. If the response is lost
after IAM may have accepted a mutation, Kingfisher reports an unknown outcome rather than claiming
failure or attempting a more destructive fallback. Verify the key state with separately authorized
credentials before retrying. JSON and TOON output expose this as `revocation_status: unknown`.

Deactivating or deleting a long-term key does not invalidate STS sessions already created from it;
those sessions can remain usable until they expire or are revoked separately.

## Custom rules

Kingfisher YAML custom rules may define these `revocation:` types:

- `Http` for a single provider API request
- `HttpMultiStep` for [lookup-then-revoke workflows](../features/multi-step-revocation.md) (up to two steps)
- `AWS` for IAM access-key revocation
- `GCP` for service-account key revocation
- `Betterleaks` for an explicit expression program (`content.expression`)

Custom Betterleaks TOML rules support `revoke` expressions and load through the same `--rules-path`
option. Their IDs receive the `custom.` namespace. See [expression programs](../rules/overview.md#betterleaks-v2-programs).
Revocation runs only through the explicit revoke command/API, never during scanning or validation.
Existing Kingfisher YAML and Betterleaks TOML rules continue to work without edits; legacy primary
validation and revocation defaults are unchanged.

Without `--fallbacks`, direct revocation remains primary-only and adds no validation requests.
`revoke --fallbacks` validates to select an environment, then executes only its action, with no
mutation failover; SDK result-based revocation instead retains its validation snapshot. Both
`reuse_primary_validation_logic` and `reuse_primary_revocation_logic` default to false. Validation
reuse does not imply revocation reuse; revocation reuse needs explicit replacement URL(s), never
implicit primary destinations. See [HTTP fallbacks](../rules/overview.md#ordered-http-fallback-endpoints).

Invoke a Kingfisher YAML custom revocation rule with:

```bash
kingfisher revoke \
  --rules-path ./custom-rules.yml \
  --rule custom.provider.token \
  -
```

See [USAGE.md](../usage/basic-scanning.md#direct-secret-revocation-with-kingfisher-revoke) for the command and
[RULES.md](../rules/overview.md) for the Kingfisher custom-rule schema.
