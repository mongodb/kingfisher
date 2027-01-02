---
title: "Blast Radius"
description: "Map identity, permissions, and resources across 43 open-source providers, including AWS and GCP."
---

# Blast Radius: supported tokens & credential formats

Blast-radius mapping helps you identify a credential's owner, visible resources,
and potentially risky permissions. Coverage depends on provider responses and
the credential's privileges. A missing resource may simply be outside the
collected evidence.

> Most mappings make authenticated network requests. Inspect only accounts and
> workspaces you are authorized to assess. Keep credential files and reports
> private. The examples use placeholders.

| Starting point | Command | Output |
| --- | --- | --- |
| Files or a repository | `kingfisher scan . --blast-radius --format toon` | Adds mappings to supported findings. Requires validation. |
| A known secret and an exact rule ID | `kingfisher blast-radius --rule betterleaks.github-pat -` | Reads the secret from standard input. Supports JSON, HTML, text and TOON. |
| A provider credential file | `kingfisher blast-radius github ./github.token` | Uses one of 43 standalone providers. Supports JSON and HTML. |

Both `blast-radius` forms default to JSON. Use `--output <PATH>` to write a file
or `--view-report` to open the interactive viewer at `127.0.0.1:7890`. These
options are mutually exclusive. Use `--format html` for a self-contained
static report.

Direct rule mapping skips pattern matching. Supply any required components
with `--var NAME=value` or `--arg VALUE`. A rule selector can match multiple
rules, so use the exact ID when mapping one credential. For custom rules,
use `--rules-path` and optionally `--no-builtins`. In provider mode, pass the
credential file as a separate argument and omit `--rule`. For AWS, omitting
the file selects the SDK's default credential chain.

The scan flag `--access-map` remains an alias for `--blast-radius`. The command
aliases are `access-map`, `access_map`, and `blast_radius`.

In **Blast Radius**, choose **Cards** to review roles, permissions and resources
for each identity. Select a provider to narrow the list, then choose **Flow Map**
to see how the filtered identities connect to recorded resources. The map shows
up to 18 distinct resources. The summary counts above it cover all providers.

![Flow Map linking one synthetic AWS identity to two S3 buckets, a Secrets Manager secret and an IAM role](../assets/screenshots/blast-radius-map.jpg)

The [synthetic report](../viewer/investigation-demo.json) links the AWS identity to
four resources. A link alone cannot establish which actions the identity can perform.
Return to **Cards** to check the evidence.

## Credential activity coverage

HTML reports show **Last used** and its source beside the credential identity. **Unavailable**
means the report has no usable history. Kingfisher reports activity that predates the start of
the scan or standalone mapping. If a provider replaces an older timestamp during authentication,
the prior history may become unavailable. Provider activity records can also lag.

Kingfisher can look up AWS IAM and Alibaba Cloud RAM access keys, Google Cloud service-account keys
(day precision), Fastly user tokens, HCP Terraform tokens, Zendesk OAuth tokens, and JFrog Access
tokens on known Artifactory or Xray instances with tracking enabled. IBM Cloud IAM activity is
available in standalone mapping and scan-time blast-radius reports.

- **Buildkite** requires GraphQL inventory access to report token activity.
- **GitHub** reports the latest matching web event before the scan or mapping began, within the
  organizations it can audit. [GitHub audit log coverage](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/identifying-audit-log-events-performed-by-an-access-token)

For standalone lookups that need additional inputs, use the exact credential IDs in the provider's
inventory and include these fields in the JSON credential file.

| Provider | JSON fields for activity lookup |
| --- | --- |
| GitHub | `token` and `activity` with a separate `audit_token` and one to four `organizations` (slugs). Set `api_endpoint` for a trusted HTTPS Enterprise endpoint. |
| GitLab Self-Managed | `token`, HTTPS `api_endpoint`, and a separate instance administrator `audit_token` for lookup before token authentication. |
| Gitea | `token`, HTTPS `api_endpoint`, and `activity` with `username`, numeric `token_id`, `audit_username`, and `audit_password` for authorized inventory access. |
| OpenAI | `token`, `key_id`, and a separate organization Admin API key as `audit_token`. Include `project_id` only for project and service-account keys. |
| Anthropic | `token`, `key_id`, and a separate Admin API key as `audit_token`. Kingfisher checks the token against the key's redacted hint. Reports show the start and precision of the latest usage bucket with requests in the 30-day window. |
| Microsoft Entra | Add `client_secret_id` (Secret ID) to the client credentials. Use a Microsoft Graph token with access to the application credential sign-in report, optionally supplied as `graph_activity_access_token`. Microsoft lists this report as available in the global cloud. |
| Jira Cloud | `token`, `base_url`, and `activity` with `account_id`, `token_id`, and a separate Atlassian admin `audit_token`. `account_id` must match the mapped account. |

## How Blast Radius Works

### Standalone Flow

```mermaid
flowchart LR
    CLI[kingfisher blast-radius] --> Args[Provider and credential input]
    Args --> Dispatch[Provider dispatch]
    Dispatch --> Provider[Provider mapper]
    Provider --> APIs[Provider APIs]
    Provider --> Passive[Passive analysis]
    Passive --> Result[AccessMapResult]
    APIs --> Result
    Result --> Output[JSON or HTML output]
```

### Scan-Time Flow

```mermaid
flowchart LR
    Scan[kingfisher scan --blast-radius] --> Detect[Detect findings]
    Detect --> Validate[Validate supported credentials]
    Validate --> Collect[AccessMapCollector]
    Collect --> Requests[AccessMapRequest values]
    Requests --> Map[Map collected requests]
    Map --> Results[AccessMapResult values]
    Results --> Report[Report and viewer output]
```

### Provider Dispatch Model

```mermaid
flowchart TD
    Request[Blast-radius request] --> Kind{Credential kind}

    Kind --> Token[Single token providers]
    Kind --> Complex[Structured credential providers]

    Token --> Trait[TokenAccessMapper]
    Trait --> Modules[GitHub GitLab Slack Gitea Bitbucket and similar providers]

    Complex --> Custom[Custom provider mapping]
    Custom --> ComplexModules[AWS GCP Azure Postgres MongoDB and other multi-field providers]

    Modules --> Result[AccessMapResult]
    ComplexModules --> Result
```

## What “supported tokens” means

The **Analysis** column in the [built-in rules catalog](../rules/builtin-rules.md)
lists all **157 built-in rules** with blast-radius analysis: **131** define Betterleaks v2
`analyze` expressions (from upstream Betterleaks, the capability overlay, and 29 bundled
`kingfisher.*` provider rules) and **57** map through native Kingfisher access-map handlers
(with 31 rules supporting both, where the native handler takes precedence during mapping).

Standalone provider support does not guarantee automatic mapping during a scan.
The scan collector in `src/scanner/validation.rs` builds `AccessMapRequest`
values from eligible findings—including native handlers such as `digitalocean`, `terraform`,
and CircleCI project tokens (`veles.secrets/circleciproject` via `/api/v1.1/projects`), plus
generic Betterleaks v2 `analyze` programs for verified credentials without a native handler.
Some providers need additional fields, such as an account ID or a trusted instance URL.

### Authorization evidence output

AWS and GCP results may populate `provider_metadata.authorization_evidence` in standalone and scan-time output. Its provider-neutral fields are:

- `principal`: canonical identity, groups, tag-key presence, and provider attributes;
- `policies`: policy or binding provenance and normalized statements;
- `paths`: ordered identity hops with `outbound`/`inbound` direction and `potential`, `conditional`, or provider-specific status;
- `role_impacts`: reachable roles with effective permission summaries and statement-level resource grants;
- `hierarchy`: visible project, folder, or organization scopes;
- `probes`: bounded, read-only API methods and their accepted, restricted, invalid, or inconclusive outcomes, with optional `region`, target `resource`, and allowlisted provider status `attributes`; and
- `limitations`: incomplete reads, traversal caps, and policy-evaluation constraints.

Structured JSON, JSONL, BSON, TOON, and SARIF reports preserve the complete evidence payload. Pretty output summarizes paths and API probes, scan HTML summarizes evidence counts, and the standalone HTML report and interactive report viewer expose policy, path, and probe details without storing condition values or response bodies.

### HTML investigation workflow

Existing commands, format names, report envelopes, and legacy severity fields remain supported.
The viewer can open older JSON and JSONL reports.

From the repository root, open the [synthetic investigation report](../viewer/investigation-demo.json)
with `kingfisher view docs/viewer/investigation-demo.json`. It includes examples for AWS,
GCP, Azure, Hugging Face and GitHub without usable credentials.

1. Open **Blast Radius**, choose **Cards** and select **AWS**.
2. Expand **Authorization evidence & probes**. In the JSON, the `probes` array records
   an accepted `ListBuckets` request and a restricted `ListRoles` request.
3. Check `paths` for the conditions on `sts:AssumeRole`. The example shows a possible
   path to `example-demo-release`. Kingfisher did not assume the role.
4. Choose **View Finding** to inspect the AWS build credential and its source location.

![AWS card with the assessment expanded to show observed ListBuckets access and conditional sts:AssumeRole evidence](../assets/screenshots/blast-radius-investigation.jpg)

### Risk and coverage

Blast-radius mapping automatically explains **what the collected permissions could allow and how
strong the evidence is**. This is included in the `blast-radius` command and scans using
`--blast-radius`; no additional flag is needed.

For example, `s3:ListBucket` is labeled **Metadata read**, while `s3:GetObject` is labeled
**Sensitive data read**. Each capability distinguishes direct access from candidate role paths and
observed API access from policy grants or conditions. These explanations reuse collected results
without additional API requests or wider discovery.

The viewer uses the assessment to highlight permissions and count resources.
In **Blast Radius**, use **Admin only** or **Risky / PrivEsc only** to narrow the
results. Existing report fields, severity and scan alerts stay unchanged.
Older reports without the assessment remain readable.

```bash
kingfisher scan . --blast-radius --format toon
kingfisher blast-radius aws ./aws.json --format json
kingfisher blast-radius gcp ./key.json --view-report
```

**Report integrations:** new blast-radius results include
`provider_metadata.authorization_evidence.assessment`. It contains a schema version, assessment
timestamp, capability categories, evidence labels, coverage, resource explanations, recommendations,
and notes. `capability_risk` is separate from the original `severity`. Structured report formats
retain this object; HTML and the viewer display it. `pretty` output does not display the assessment.
The timestamp records when the assessment was generated and intentionally varies between runs;
exclude `observed_at` when comparing otherwise equivalent snapshots.

A policy grant or candidate role path does not prove live data access. An accepted API observation
establishes only its recorded method, target, and scope; conditions and uninspected controls can
still restrict access.

Coverage values are `unknown`, `partial`, or `recorded`. `recorded` describes the collected snapshot
and does not assert account-wide completeness. Detailed assessments retain at most 4096 capability
records and 1000 resources per identity, with up to 256 permissions per resource; legacy report data
is retained separately. Condition values
and provider response bodies are not included in policy evidence.

### Explicit cloud scope expansion

Default AWS discovery uses the SDK-selected region. Default GCP discovery stays within the home
project and its readable ancestry. Broader scope is opt-in for both scanning and standalone mapping:

```bash
kingfisher blast-radius aws ./aws.json --aws-region us-east-1 --aws-region us-west-2
kingfisher scan . \
  --blast-radius \
  --aws-region us-east-1 \
  --gcp-project production-project \
  --format toon
kingfisher blast-radius gcp ./key.json --gcp-project production-project
```

AWS accepts at most eight explicit regions and inventories global IAM/S3 resources once. The CLI
accepts at most seven additional GCP projects, reserving the eighth scope for each credential's home
project; additional projects use their own visible IAM
context. Scope expansion adds network requests, latency, and possible API quota/cost. No target roles
are assumed and no discovered service accounts are impersonated. GCP inventory follows at most eight
pages per service, with bounded response sizes and deadlines; earlier pages and independent service
results survive later failures. API denials and traversal limits remain visible in the evidence.

Scope flags expand native AWS/GCP access-map handlers, including imported Betterleaks rules with
an AWS or GCP handler. Custom Betterleaks expression-based analysis without a native handler uses
the scope defined by its analysis program; `--aws-region` and `--gcp-project` do not rewrite or
expand that program's requests. GCP API-key probes are also separate from service-account project
inventory. Use standalone provider credential mapping for native regional/project inventory.

The page and request deadlines are not an aggregate blast-radius deadline. Services and requested
regions/projects run sequentially, so slow or throttled providers can take several minutes. For a
hard CI wall-clock bound, configure a job/process timeout; no overall cancellation budget is
currently propagated across the mapping phase.

Azure returns direct/group-inherited ARM role bindings with action exclusions and condition-presence
evidence. GitHub, GitLab and Gitea mapping retains the validated enterprise instance and
blocks redirects. Resource visibility is not promoted to write capability. Per-resource assessments
remain scoped to the owning organization. Webhook analysis is passive and exports the origin instead
of a credential-bearing URL; it does not establish webhook liveness.

## Providers and supported credential formats

### Standalone credential file reference

Use `kingfisher blast-radius <provider> <file>` with the following provider
names. For JSON files, use string values for each listed field. Verify the
destination before using any instance URL or domain from a credential file.
The sections below the table cover the remaining providers in more detail.

| Provider | Credential file contents |
| --- | --- |
| `airtable`, `circleci`, `digitalocean`, `fastly`, `hubspot`, `ibmcloud`, `sendgrid`, `sendinblue` (also `brevo`), `square`, `stripe`, `terraform` | One plain-text token or API key for the named provider. |
| `mysql` | A MySQL connection URI, e.g. `mysql://user:password@db.example.invalid:3306/app`. |
| `algolia` | JSON with `app_id` and `api_key`. |
| `auth0` | JSON with `client_id`, `client_secret`, and `domain`. |
| `paypal` | JSON with `client_id` and `client_secret`. |
| `plaid` | JSON with `client_id` and `secret`. |
| `shopify`, `zendesk` | JSON with `token` and `subdomain`. Supply just the store or tenant name. |
| `jira` | JSON with `token` and `base_url`. See [activity lookup](#credential-activity-coverage) for optional audit fields. |
| `artifactory`, `xray` | JSON with `token` and optional `base_url`. Omitting the URL limits mapping to a shared JFrog cloud ping. |

### GitHub (`github`)

- **Credential**: a single GitHub token string (read from a file for `kingfisher blast-radius github <FILE>`).
- **Token types supported**: any token accepted by GitHub’s REST API `Authorization` scheme used by Kingfisher (`Authorization: token <TOKEN>`), including:
  - Classic PATs (commonly `ghp_...`)
  - Fine-grained PATs (commonly `github_pat_...`)
  - OAuth / user tokens (various prefixes; GitHub controls these)
  - GitHub App tokens (Kingfisher detects `ghu_...` and `ghs_...` and uses the installations APIs for richer mapping)

#### Standalone example (GitHub)

```bash
printf '%s' 'ghp_example...' > ./github.token
kingfisher blast-radius github ./github.token --format json > github.blast-radius.json
```

#### Notes (GitHub)

- A plain token uses `https://api.github.com`. For GitHub Enterprise Server,
  supply a JSON file with `token` and `api_endpoint`, such as
  `https://github.example.invalid/api/v3`.

### GitLab (`gitlab`)

- **Credential**: a single GitLab token string (read from a file for `kingfisher blast-radius gitlab <FILE>`).
- **Token types supported**: any token accepted by GitLab’s `PRIVATE-TOKEN` header (PATs like `glpat-...`, plus other GitLab token types that work with that header).

#### Standalone example (GitLab)

```bash
printf '%s' 'glpat-example...' > ./gitlab.token
kingfisher blast-radius gitlab ./gitlab.token --format json > gitlab.blast-radius.json
```

#### Notes (GitLab)

- A plain token uses `https://gitlab.com/api/v4/`. For GitLab Self-Managed,
  supply a JSON file with `token` and `api_endpoint`, such as
  `https://gitlab.example.invalid/api/v4`.
- Implementation provenance: identity and membership enumeration follow GitLab's vendor REST API
  documentation for [the current user](https://docs.gitlab.com/api/users/#retrieve-the-current-user)
  and [project listing](https://docs.gitlab.com/api/projects/#list-all-projects). Requests and
  pagination use the MIT/Apache-2.0-licensed Rust `gitlab` client.

### Slack (`slack`)

- **Credential**: a single Slack token string (read from a file for `kingfisher blast-radius slack <FILE>`).
- **Token types supported**: tokens accepted by Slack Web API with `Authorization: Bearer <TOKEN>` (for example `xoxp-...`, `xoxb-...`, etc.).  
  Kingfisher derives scopes from the `x-oauth-scopes` response header when Slack returns it.

#### Standalone example (Slack)

```bash
printf '%s' 'xoxp-example...' > ./slack.token
kingfisher blast-radius slack ./slack.token --format json > slack.blast-radius.json
```

### AWS (`aws`)

- **Credential**: AWS access key credentials. Supply a file to select a specific
  identity. Running `kingfisher blast-radius aws` without a file maps the
  identity resolved by the AWS SDK's default credential chain.
- **Supported formats for `kingfisher blast-radius aws <FILE>`**:
  - **JSON object** with case-insensitive support for the following keys:
    - `access_key_id` / `accessKeyId` / `aws_access_key_id` / `AccessKeyId`
    - `secret_access_key` / `secretAccessKey` / `aws_secret_access_key` / `SecretAccessKey`
    - optional `session_token` / `sessionToken` / `aws_session_token` / `SessionToken`
  - **Key/value file** containing `KEY=VALUE` lines (comments allowed with `#`), supporting:
    - `aws_access_key_id` or `access_key_id`
    - `aws_secret_access_key` or `secret_access_key`
    - optional `aws_session_token` or `session_token`
    - optional shell-style `export` prefixes and quoted values

#### Standalone examples (AWS)

```bash
cat > ./aws.json <<'EOF'
{
  "access_key_id": "AKIA....",
  "secret_access_key": "....",
  "session_token": "...."
}
EOF

kingfisher blast-radius aws ./aws.json --format json > aws.blast-radius.json
```

```bash
cat > ./aws.env <<'EOF'
aws_access_key_id=AKIA....
aws_secret_access_key=....
aws_session_token=....
EOF

kingfisher blast-radius aws ./aws.env --format json > aws.blast-radius.json
```

Kingfisher performs read-only enumeration for the IAM principal and, when allowed by the credential, visible resources in several common AWS services including S3, EC2, IAM, Lambda, DynamoDB, KMS, Secrets Manager, SQS, SNS, RDS, ECR, SSM Parameter Store, and Amazon Bedrock. Enumeration follows paginated API responses, and IAM users include permissions inherited from IAM groups.

#### Amazon Bedrock discovery

By default, both `scan --blast-radius` and `blast-radius aws` inspect Bedrock in the
AWS SDK's selected region. To choose the scope explicitly, repeat `--aws-region`
for each region to inspect.

```bash
kingfisher blast-radius aws ./aws.json --aws-region us-west-2 --format json
```

Kingfisher uses the AWS credential being mapped and SigV4 signing; an ambient
`AWS_BEARER_TOKEN_BEDROCK` does not replace that credential. This discovery also runs when IAM
policy reads are unavailable.

- `ListFoundationModels` records up to 100 `bedrock_foundation_model` resources.
- `ListInferenceProfiles` independently records up to 100 `bedrock_inference_profile` resources,
  across at most two pages. A denied catalog read does not suppress profile discovery.
- `GetFoundationModelAvailability` checks at most eight model IDs, drawn from the visible catalog
  and same-region models referenced by visible profiles, independently of the catalog resource cap.
  Sampling cycles through provider prefixes in sorted order, taking each provider's model IDs in
  sorted order. This spreads checks across providers; models outside the sample remain untested.
  It retains
  `authorization_status`, `entitlement_availability`, `agreement_availability` (when returned), and
  `region_availability` in `provider_metadata.authorization_evidence.probes[].attributes`.

Each Bedrock request has a five-second deadline and one attempt, with at most 11 requests per
region. Reports include the region and target model ARN on probes, list any coverage limits, and
preserve useful results when a request is denied, throttled, or times out. The standalone HTML graph
uses model IDs as probe labels and keeps the full ARN in the details. Cross-region profiles do
not cause discovery requests in their destination regions.

An `accepted` probe means the specific read-only API call succeeded. A catalog entry, an `ACTIVE`
profile, or an `AUTHORIZED` availability status does **not** prove the credential can invoke the
model. A denied read likewise does not prove inference access is denied. Resources carry only
observed discovery permissions; visible IAM policies may separately indicate potential inference
permissions, subject to model scope, conditions, and other policy restrictions.

Kingfisher does not call `Converse` or `InvokeModel`, enable models, submit use-case forms, create
agreements, or inspect billing credits. First invocation of some third-party models can initiate a
Marketplace subscription and constitutes EULA acceptance; see the
[AWS model-access documentation](https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html).
The existing long-lived and short-lived Bedrock bearer-token detectors remain detection-only;
this mapping accepts AWS access-key credentials, including an optional session token.

Bedrock probes populate `provider_metadata.authorization_evidence` even without IAM read access.
When IAM read access is available, that evidence also includes:

- canonical IAM identity metadata, user group membership, and principal tag-key presence;
- managed and inline policy statements with attachment provenance, including group inheritance;
- role trust-policy statements;
- potential direct and one-additional-hop role-assumption paths;
- `role_impacts` that pair each reachable role with its effective action summary and the
  statement-level resource scopes those actions grant; and
- explicit coverage limits when IAM reads are denied or safety caps are reached.

Reachable roles are also emitted in the top-level `roles` list. Their permissions contribute to the
credential's effective permission summary and severity, while their policy resource patterns appear
as `assumable_role_scope` resources. This makes a path such as credential → deployment role →
production Lambda function visible in JSON/TOON/SARIF and in both blast-radius viewers without
mixing the role's policy-derived resources with resources directly enumerated by the original
session.

Role paths and their resource impact are derived passively. Kingfisher does not call
`sts:AssumeRole` or mint credentials for a discovered role. A path marked `potential` or
`conditional` is included in effective blast radius; a `trust_only` path is retained for
investigation but is not counted as granted access because no matching identity-policy allow was
found. The listed role resources come from visible IAM policy statements, not API enumeration under
an assumed-role session. Permissions boundaries, session policies, organization policies, resource
control policies, resource policies, and request context can further restrict access. Condition
values are used only for local evaluation and are not retained in reports; reports contain condition
operator and key names.

IAM policy summaries are intentionally conservative: explicit denies, `NotAction`, resource scoping, and conditions are called out in risk notes because a flat action list cannot fully reproduce AWS policy evaluation. Global services are mapped account-wide; regional services use the region selected by the AWS SDK configuration unless explicit `--aws-region` values are supplied.

### Alibaba Cloud (`alibaba` / `aliyun`)

- **Credential**: an Alibaba Cloud access key pair, with an optional STS security token.
- **Supported formats for `kingfisher blast-radius alibaba <FILE>`**:
  - **JSON object** with support for:
    - `access_key_id` / `accessKeyId` / `AccessKeyId`
    - `access_key_secret` / `accessKeySecret` / `AccessKeySecret`
    - optional `security_token` / `securityToken` / `SecurityToken`
  - **Key/value file** containing `KEY=VALUE` or `KEY: VALUE` lines, supporting:
    - `access_key_id` or `AccessKeyId`
    - `access_key_secret` or `AccessKeySecret`
    - optional `security_token` or `SecurityToken`

#### Standalone examples (Alibaba Cloud)

```bash
cat > ./alibaba.json <<'EOF'
{
  "access_key_id": "LTAI....",
  "access_key_secret": "....",
  "security_token": "...."
}
EOF

kingfisher blast-radius alibaba ./alibaba.json --format json > alibaba.blast-radius.json
```

```bash
cat > ./alibaba.env <<'EOF'
access_key_id=LTAI....
access_key_secret=....
security_token=....
EOF

kingfisher blast-radius alibaba ./alibaba.env --format json > alibaba.blast-radius.json
```

Kingfisher resolves the Alibaba Cloud caller identity with `sts:GetCallerIdentity` for both long-lived access key pairs and STS temporary credentials discovered during scanning. Current coverage is identity-focused: it maps the account and resolved RAM principal, and records that broader Alibaba service enumeration is not yet available.

### GCP (`gcp`)

- **Standalone provider credential**: a Google Cloud **service account key JSON** file.
- **Scan/direct-rule credential**: Google API keys detected by `betterleaks.gcp-api-key` are mapped when `--blast-radius` is enabled or when that rule is passed to `kingfisher blast-radius --rule`.

#### Standalone example (GCP)

```bash
kingfisher blast-radius gcp ./service-account.json --format json > gcp.blast-radius.json
```

#### Google API-key example

```bash
printf '%s' 'AIza...' \
  | kingfisher blast-radius --rule gcp-api-key - --format json \
  > google-api-key.blast-radius.json
```

Google API-key mapping runs four fixed GET probes with at most four requests in flight: Identity Toolkit public project configuration, Gemini model listing, Cloud Translation language listing, and YouTube language listing. Gemini, Translation, and YouTube receive the key in the `x-goog-api-key` header; Identity Toolkit follows the validation contract and sends it as the `key` query parameter. Results retain a structured outcome for every probe under `provider_metadata.authorization_evidence.probes`; only a successful response contributes an observed read-only permission and exposed service resource. Restriction errors, invalid-key errors, disabled services, timeouts, and unrecognized responses do not grant permissions. Because the Identity Toolkit request uses a query parameter, URL/request-target logging can expose that credential; protect such logs accordingly.

This is intentionally a narrow empirical map, not an exhaustive Google API sweep. A successful probe proves only that exact read method. Method-specific API restrictions may deny other calls on the same service, application restrictions may make the key usable only from an allowed IP/referrer/app, and services outside the allowlist may still accept the key. The mapper never invokes generation, translation, sign-in, write, mutation, or administrative methods.

For Gemini, this establishes model-list acceptance only. It does not establish `generateContent`
permission, paid inference availability, remaining quota, account credit, or a spending limit.
This mapping is wired to the classic Google API-key rule (`gcp-api-key`, `AIza…` credentials).
The separate Gemini credential detector (`gcp-gemini-api`, including newer `AQ.…` credentials)
currently provides validation metadata without an automatic blast-radius mapper.
Vertex AI uses GCP identities and IAM; visible policy permissions may supply context through the
service-account mapper, but there is no dedicated Vertex inference or billing assessment.

#### Service-account permissions and limits

Kingfisher resolves the service account and reads visible project, folder, and organization IAM policies. When the credential exposes `iam.serviceAccounts.getIamPolicy`, it also uses bounded, read-only policy checks on visible target service accounts to find direct impersonation grants. Authorization evidence records the scope that contributed each role binding, expands roles into permissions, and records both inbound and outbound authorization-capability paths involving visible service accounts. Relationships distinguish access-token creation, OpenID-token creation, `actAs`, signing, and delegation permissions. For target service accounts reachable through access-token or signing capabilities, `role_impacts` matches the target to its visible project/folder/organization role bindings, expands those roles, and pairs their permissions with the hierarchy scopes they affect. `actAs`, OpenID-token, and delegation-only relationships remain path evidence without inheriting the target's Google API roles. Propagated roles are included in the effective severity and their scopes appear as `impersonated_service_account_scope` resources. The mapper also enumerates visible resources in the key's project across services including Cloud Storage, BigQuery, Secret Manager, Compute Engine, Cloud SQL, Pub/Sub, Cloud Run, Artifact Registry, GKE, Cloud KMS, Cloud Functions, Firestore, and Spanner.

GCP analysis is best effort and passive: Kingfisher does not mint an access token for a discovered target service account or repeat resource enumeration as that target. Conditional bindings and deny policies are not fully evaluated, Google group membership is not resolved, inventory is capped at eight pages per service, and direct target-policy checks are capped at 128 visible service accounts. Live resource enumeration uses the home project and any explicitly selected `--gcp-project` scopes; inherited folder or organization roles can also apply to uninspected descendants. Target role impact is limited to bindings visible in the hierarchy policies the original credential can read. Earlier pages and independent service results are retained after failures. These limits are included in `provider_metadata.authorization_evidence.limitations`.

### Microsoft Azure, Entra ID, and Microsoft Graph (`azure`)

The Azure mapper supports three credential families:

- **Azure Storage account key**:
  - `storage_account`
  - `storage_key` (base64-encoded account key)
- **Microsoft Entra application / service-principal credentials**:
  - `tenant_id`, `client_id`, and `client_secret`
  - Azure CLI aliases are accepted: `tenant`, `appId`, and `password`
  - Azure SDK/environment aliases such as `AZURE_TENANT_ID`,
    `AZURE_CLIENT_ID`, and `AZURE_CLIENT_SECRET` are also accepted in
    `KEY=VALUE` files
- **Existing OAuth2 access tokens**:
  - `graph_access_token` for Microsoft Graph
  - `management_access_token` or `arm_access_token` for Azure Resource Manager
  - `access_token` for a single token; Kingfisher uses the JWT audience to
    distinguish Azure Resource Manager from Microsoft Graph when possible

#### Standalone example (Azure Storage)

```bash
cat > ./azure-storage.json <<'EOF'
{
  "storage_account": "mystorageacct",
  "storage_key": "base64=="
}
EOF

kingfisher blast-radius azure ./azure-storage.json --format json > azure.blast-radius.json
```

Kingfisher treats the account key as full-control Storage credentials and performs best-effort enumeration across Blob containers, File shares, and Queue resources reachable with that key.

#### Standalone example (Microsoft Entra client credentials)

```bash
cat > ./azure-entra.json <<'EOF'
{
  "tenant_id": "11111111-2222-4333-8444-555555555555",
  "client_id": "12345678-90ab-4cde-8f01-234567890abc",
  "client_secret": "..."
}
EOF

kingfisher blast-radius azure ./azure-entra.json --format json > azure.blast-radius.json
```

For Entra client credentials, Kingfisher requests separate access tokens for
Microsoft Graph and Azure Resource Manager using each resource's `/.default`
scope. It uses these tokens for read-only mapping of the following information.

- the Entra user or service principal and tenant;
- Graph application permissions or delegated scopes carried by the token;
- transitive Entra group and directory-role membership when allowed;
- visible Azure subscriptions and resource groups;
- direct Azure RBAC assignments, group-inherited assignments when Entra group
  membership is visible, and their role definitions.

Graph and Azure Resource Manager permission failures are recorded as partial
results instead of discarding identity or token-claim context that was already
resolved. Enumeration is capped to avoid unbounded traversal in very large
enterprise tenants.

#### Existing OAuth2 token example

```bash
cat > ./azure-token.json <<'EOF'
{
  "graph_access_token": "eyJ...",
  "management_access_token": "eyJ..."
}
EOF

kingfisher blast-radius azure ./azure-token.json --format json
```

A single access token only maps the API audience for which it was issued.
Supplying both Graph and management tokens gives the broadest view. Kingfisher
decodes JWT claims for mapping hints, but API calls remain the source of truth;
Microsoft access-token formats are not guaranteed to remain readable JWTs.

#### Sovereign and private endpoint overrides

Credential documents may set `authority_host`, `graph_base_url`, and
`management_base_url` for Microsoft national clouds or authorized test/private
endpoints. Keep all three values aligned with the target cloud. Kingfisher sends
the optional `graph_activity_access_token` to the configured Graph endpoint.

During scanning, validated Entra client secrets with their tenant and client
IDs can feed `scan --blast-radius`. For existing Microsoft OAuth2 tokens, use
the standalone credential file above.

### Azure DevOps (scan `--blast-radius` only)

The legacy `kingfisher.azure.devops.*` YAML rules loaded through `--rules-path`
can supply a validated PAT and organization to the scan collector. The current
bundle has no matching Azure DevOps mapping, and `azure-devops` is unavailable
as a standalone provider.

### PostgreSQL (`postgres`)

- **Credential**: a single Postgres connection URI string (read from a file).

#### Standalone example (Postgres)

```bash
printf '%s' 'postgres://user:pass@db.example.com:5432/mydb' > ./postgres.uri
kingfisher blast-radius postgres ./postgres.uri --format json > postgres.blast-radius.json
```

Kingfisher derives role attributes and memberships from PostgreSQL's documented
[`pg_roles`](https://www.postgresql.org/docs/current/view-pg-roles.html) and
[`pg_auth_members`](https://www.postgresql.org/docs/current/catalog-pg-auth-members.html) catalogs.
Database checks use PostgreSQL's
[`has_database_privilege`](https://www.postgresql.org/docs/current/functions-info.html) function;
effective table privileges come from
[`pg_catalog.pg_tables`](https://www.postgresql.org/docs/current/view-pg-tables.html) combined with
[`has_table_privilege`](https://www.postgresql.org/docs/current/functions-info.html), so inherited
role and `PUBLIC` privileges are included.
The PostgreSQL source and documentation carrying these interfaces use the permissive PostgreSQL
License.

### MongoDB (`mongodb` / `mongo`)

- **Credential**: a single MongoDB connection URI string (read from a file), including `mongodb+srv://...` URIs.

#### Standalone example (MongoDB)

```bash
printf '%s' \
  'mongodb+srv://user:pass@cluster.example.net/?retryWrites=true&w=majority' \
  > ./mongodb.uri
kingfisher blast-radius mongodb ./mongodb.uri --format json > mongodb.blast-radius.json
```

### Hugging Face (`huggingface` / `hf`)

- **Credential**: a single Hugging Face token string (read from a file for `kingfisher blast-radius huggingface <FILE>`).
- **Token types supported**: tokens accepted by the Hugging Face API with `Authorization: Bearer <TOKEN>`, including:
  - User access tokens (commonly `hf_...`)
  - Organization API tokens (commonly `api_org_...`)

Kingfisher queries the `/api/whoami-v2` endpoint to resolve the token identity,
role, and organization memberships. It uses Hugging Face's vendor-documented unified repository
storage listings for the user and each organization to map visible models, datasets, Spaces, and
storage buckets. Resource visibility
(`public`, `private`, or protected Spaces) and storage usage are included when
reported by the API.

#### Standalone example (Hugging Face)

```bash
printf '%s' 'hf_example...' > ./huggingface.token
kingfisher blast-radius huggingface ./huggingface.token \
  --format json \
  > huggingface.blast-radius.json
```

#### Notes (Hugging Face)

- Blast-radius mapping uses `https://huggingface.co/api` as the API base.
- Token role (`read`, `write`, or `fineGrained`) is derived from the `auth`
  section of the whoami response when available.
- Fine-grained tokens are not treated as administrator tokens. Their exact
  per-resource scopes are not exposed by `whoami`, so the map reports resources
  the token could enumerate and notes that limitation.
- Organization roles (`no_access`, `read`, `contributor`, `write`, and `admin`)
  are recorded separately from the token role because effective access is the
  intersection of both.
- Implementation provenance: the response fields and repository inventory routes are defined in
  Hugging Face's [Hub OpenAPI schema](https://huggingface.co/.well-known/openapi.json), and bucket
  behavior follows the official [Storage Buckets guide](https://huggingface.co/docs/hub/storage-buckets).
  Identity and token-role handling also follows the Apache-2.0
  [`huggingface_hub` v0.24.3 SDK](https://github.com/huggingface/huggingface_hub/tree/v0.24.3).

### Gitea (`gitea`)

- **Credential**: a single Gitea token string (read from a file for `kingfisher blast-radius gitea <FILE>`).
- **Token types supported**: any token accepted by Gitea's `Authorization: token <TOKEN>` header (personal access tokens).

Kingfisher queries `/api/v1/user` for identity, enumerates organizations via `/api/v1/user/orgs`, and lists accessible repositories via `/api/v1/user/repos`. Repository-level permissions (admin, push, pull) are used to classify risk.

#### Standalone example (Gitea)

```bash
printf '%s' 'your_gitea_pat...' > ./gitea.token
kingfisher blast-radius gitea ./gitea.token --format json > gitea.blast-radius.json
```

#### Notes (Gitea)

- A plain token uses `https://gitea.com/api/v1/`. For a self-hosted instance,
  supply a JSON file with `token` and `api_endpoint`, such as
  `https://gitea.example.invalid/api/v1`.
- If the token belongs to a site administrator, severity is classified as Critical.

### Bitbucket (`bitbucket`)

- **Credential**: a single Bitbucket token string (read from a file for `kingfisher blast-radius bitbucket <FILE>`).
- Supply a bearer token accepted by Bitbucket Cloud’s `/2.0/user` endpoint. The mapper does not use Basic authentication.

Kingfisher queries `/2.0/user` for identity, enumerates workspace memberships and permissions via `/2.0/user/permissions/workspaces`, and lists accessible repositories via `/2.0/repositories?role=member`. Workspace ownership and private repository access are used to classify risk.

#### Standalone example (Bitbucket)

```bash
printf '%s' 'your_bitbucket_token...' > ./bitbucket.token
kingfisher blast-radius bitbucket ./bitbucket.token --format json > bitbucket.blast-radius.json
```

#### Notes (Bitbucket)

- Blast-radius mapping uses `https://api.bitbucket.org/2.0` as the API base.
- Workspace owners are classified as High severity.

### Buildkite (`buildkite`)

- **Credential**: a single Buildkite API token string (read from a file for `kingfisher blast-radius buildkite <FILE>`).
- **Token types supported**: tokens accepted by Buildkite's REST API with `Authorization: Bearer <TOKEN>` (API access tokens, commonly `bkua_...`).

Kingfisher queries `/v2/access-token` for token metadata and scopes, `/v2/user` for identity, `/v2/organizations` for organization memberships, and `/v2/organizations/{org}/pipelines` for pipeline enumeration. Token scopes and organization access are used to classify risk.

#### Standalone example (Buildkite)

```bash
printf '%s' 'bkua_example...' > ./buildkite.token
kingfisher blast-radius buildkite ./buildkite.token --format json > buildkite.blast-radius.json
```

#### Notes (Buildkite)

- Blast-radius mapping uses `https://api.buildkite.com/v2` as the API base.
- Tokens with `write_organizations` or `write_teams` scopes are classified as High severity.

### Harness (`harness`)

- **Credential**: a single Harness API key / personal access token (PAT) string (read from a file for `kingfisher blast-radius harness <FILE>`).
- **Auth header**: Harness APIs authenticate via `x-api-key: <TOKEN>` (see the Harness API docs).

Kingfisher performs best-effort, read-only enumeration:

- Queries the API key aggregate endpoint for basic token metadata (when available).
- Enumerates organizations via `GET https://app.harness.io/v1/orgs` and projects via `GET https://app.harness.io/v1/orgs/{org}/projects` when the key has permission.

If organizations/projects are not enumerable (scope-limited keys), Kingfisher still produces a blast-radius record with a conservative severity and a note explaining the limitation.

#### Standalone example (Harness)

```bash
printf '%s' 'pat.example...' > ./harness.token
kingfisher blast-radius harness ./harness.token --format json > harness.blast-radius.json
```

#### Notes (Harness)

- Blast-radius mapping uses `https://app.harness.io` as the API base.

### OpenAI (`openai`)

- **Credential**: a single OpenAI API key string (read from a file for `kingfisher blast-radius openai <FILE>`).
- **Token types supported**: OpenAI keys accepted by `Authorization: Bearer <TOKEN>` (for example `sk-...`, `sk-proj-...`, `sk-svcacct-...`).

Kingfisher performs only documented read-only inventory requests. It does not send synthetic write
requests or infer access to one endpoint from another endpoint's response. Current inventory uses:

- `GET https://api.openai.com/v1/models` to verify Models API read access and enumerate visible models.
- `GET https://api.openai.com/v1/organization/projects` for project visibility when the key has permission.
- For organization admin keys, documented GET-only project administration inventory: API keys,
  service accounts, users, model policies, hosted-tool settings, and model rate limits.
- `GET https://api.openai.com/v1/files` to enumerate visible uploaded files when the key has file-list access.
- `GET https://api.openai.com/v1/assistants` to enumerate visible assistants when the key has assistant read access.
- `GET https://api.openai.com/v1/fine_tuning/jobs` to enumerate visible fine-tuning jobs when the key has fine-tuning read access.

#### Standalone example (OpenAI)

```bash
printf '%s' 'sk-example...' > ./openai.token
kingfisher blast-radius openai ./openai.token --format json > openai.blast-radius.json
```

#### Notes (OpenAI)

- Blast-radius mapping uses `https://api.openai.com/v1` as the API base.
- Access is reported only when a list endpoint returns data successfully; no write permission or
  inference capability is claimed from these read-only requests.
- Project key, service-account, and user inventory requires an authorized organization admin
  credential and readable projects. Lists are best effort and currently use initial pages;
  a denied administration step can leave later project inventory uninspected.
- Configured model rate limits describe request/token throughput where returned. They are not
  available credit, remaining quota, a spending cap, or a calculation of financial exposure.
- OpenAI does not expose a stable public identity endpoint for every API-key family, so the mapper
  identifies the credential by key family and observed inventory rather than reusing an
  undocumented identity response schema.
- Endpoint selection follows OpenAI's vendor API reference for models, files, assistants,
  fine-tuning jobs, and organization administration. Supported endpoints use the MIT-licensed Rust
  `async-openai` client generated from OpenAI's
  [OpenAPI specification](https://github.com/openai/openai-openapi/blob/master/openapi.yaml).

### Anthropic (`anthropic`)

- **Credential**: a single Anthropic API key string (read from a file for `kingfisher blast-radius anthropic <FILE>`).
- **Token types supported**: Anthropic keys accepted via `x-api-key`, including standard API keys and admin-style keys when exposed by Anthropic.

Kingfisher performs read-only enumeration via:

- `GET https://api.anthropic.com/v1/models` to enumerate visible models.
- `GET https://api.anthropic.com/v1/organizations/api_keys/me` or `GET https://api.anthropic.com/v1/api_keys/me` to introspect the current key when supported.
- `GET https://api.anthropic.com/v1/organizations/api_keys` to enumerate visible organization API keys when the credential can access them.

#### Standalone example (Anthropic)

```bash
printf '%s' 'sk-ant-api-example...' > ./anthropic.token
kingfisher blast-radius anthropic ./anthropic.token --format json > anthropic.blast-radius.json
```

#### Notes (Anthropic)

- Blast-radius mapping uses `https://api.anthropic.com/v1` as the API base.
- Keys that can enumerate organization API keys are treated as having broader administrative visibility.
- Models and available key metadata provide read-only context. The mapper does not send model
  prompts or calculate remaining credit, spend limits, or maximum financial exposure.
- Current-key identity and permissions remain unknown when direct introspection is unavailable;
  visibility of an organization key does not establish that it is the supplied credential.

### Salesforce (`salesforce`)

- **Credential**: Salesforce access token plus instance domain.
- **Supported standalone formats** for `kingfisher blast-radius salesforce <FILE>`:
  - JSON:
    - `token` (or `access_token`)
    - `instance_url` (or `instance`), such as `https://mydomain.my.salesforce.com`
  - Free-form text containing both:
    - a Salesforce access token (`00...!...`)
    - an instance host (`<instance>.my.salesforce.com`, a sandbox My Domain, or a legacy host such as `na123.salesforce.com`)

Kingfisher performs read-only enumeration via:

- `GET /services/data/` to negotiate the newest API version advertised by the org (falling back to `v60.0` if discovery fails).
- `GET /services/data/<version>/limits` to confirm API access and gather account-level API context.
- `GET /services/oauth2/userinfo` for identity metadata when available.
- `GET /services/data/<version>/sobjects` for effective per-object query, search, create, update, delete, and undelete capabilities.
- Read-only SOQL queries for the current user's profile and role, assigned permission sets and permission-set groups, and high-signal effective permissions exposed by `UserPermissionAccess` (best-effort).

Object capabilities are prioritized so sensitive CRM, identity, content, audit, and custom objects remain visible when an org exposes more than the report limit. Salesforce record sharing and field-level security can further restrict the records and fields available within an object.

#### Standalone example (Salesforce)

```bash
cat > ./salesforce.json <<'EOF'
{
  "token": "00DE0X0A0M0PeLE!AQcAQH0dMHEXAMPLE...",
  "instance_url": "https://mydomain.my.salesforce.com"
}
EOF

kingfisher blast-radius salesforce ./salesforce.json --format json > salesforce.blast-radius.json
```

#### Notes (Salesforce)

- Blast-radius mapping accepts production My Domain, sandbox My Domain, and legacy Salesforce instance hosts. Authentication hosts such as `login.salesforce.com` and non-Salesforce hosts are rejected.
- The mapper is read-only and does not issue record-count, export, or data-retrieval queries.

### Weights & Biases (`weightsandbiases` / `wandb`)

- **Credential**: a single Weights & Biases API key string (read from a file for `kingfisher blast-radius weightsandbiases <FILE>`).
- **Token types supported**:
  - Legacy 40-character hex API keys
  - New v1 keys (`wandb_v1_...`)

Kingfisher performs read-only identity resolution via:

- `POST https://api.wandb.ai/graphql` with a GraphQL `viewer` query.

#### Standalone example (Weights & Biases)

```bash
printf '%s' 'wandb_v1_example...' > ./wandb.token
kingfisher blast-radius weightsandbiases ./wandb.token --format json > wandb.blast-radius.json
```

#### Notes (Weights & Biases)

- Blast-radius mapping uses `https://api.wandb.ai/graphql` as the API endpoint.
- W&B key introspection does not currently expose fine-grained scopes in this workflow, so risk is reported conservatively.

### Microsoft Teams (`microsoftteams` / `msteams`)

Supply a single HTTPS Incoming Webhook URL in a text file. The mapper recognizes
legacy `outlook.office.com/webhook/…` URLs and workflow-style
`<tenant>.webhook.office.com/webhookb2/…` URLs.

Mapping is **passive**. Kingfisher parses the tenant and webhook identifiers,
records the origin in `token_details.url`, and assigns Medium severity for
potential message posting. It sends no probe and cannot confirm that a webhook
is active or that posting would succeed.

#### Standalone example (Microsoft Teams)

```bash
printf '%s' 'https://contoso.webhook.office.com/webhookb2/demo@tenant/IncomingWebhook/example/channel' > ./teams.webhook
kingfisher blast-radius microsoftteams ./teams.webhook --format json --no-update-check
```

### monday.com (`monday`)

- **Credential**: a single monday.com API token (read from a file for `kingfisher blast-radius monday <FILE>`).
- **Token types supported**: personal or account-level API tokens accepted by the monday.com GraphQL API with the `Authorization: <TOKEN>` header (the JWT-style token is sent verbatim, without the `Bearer` prefix — this matches monday.com's native scheme).

Kingfisher performs read-only enumeration against `https://api.monday.com/v2`:

- `me { ..., account { id, name, slug, plan { tier } }, teams { name } }` for caller identity, role, and account metadata
- `workspaces(limit: 100) { id, name, kind, state }` for workspace-level resource exposure
- `boards(limit: 50) { id, name, board_kind, state }` for board-level resource exposure

Severity is Critical for account administrators, High for standard members with broad workspace/board visibility (>5 workspaces or >20 boards), Medium for standard members with any workspace/board access, and Low for guest/viewer tokens or empty accounts.

#### Standalone example (monday.com)

```bash
printf '%s' 'eyJhbGciOi...' > ./monday.token
kingfisher blast-radius monday ./monday.token --format json > monday.blast-radius.json
```

#### Notes (monday.com)

- Blast-radius mapping currently uses `https://api.monday.com/v2` (GraphQL v2) as the API base.
- monday.com API tokens do not carry granular scopes; permissions follow the underlying user's role (admin/member/viewer/guest).
- `provider_metadata.version` carries the monday.com plan tier when exposed by the account.
- The standalone provider remains available. The validated `betterleaks.monday-api-token.1` rule
  also supports automatic `scan --blast-radius` collection.

### Asana (`asana`)

- **Credential**: a single Asana access token (read from a file for `kingfisher blast-radius asana <FILE>`).
- **Token types supported**: tokens accepted by Asana's REST API with `Authorization: Bearer <TOKEN>`:
  - Legacy OAuth / personal access tokens (`0/...`)
  - Personal Access Tokens V1 (`1/<user_gid>:<secret>`)
  - Personal Access Tokens V2 (`2/<app_gid>/<user_gid>:<secret>`)

Kingfisher performs read-only enumeration against `https://app.asana.com/api/1.0`:

- `GET /users/me?opt_fields=gid,name,email,resource_type,workspaces.gid,workspaces.name,workspaces.is_organization,workspaces.resource_type` for caller identity and accessible workspaces/organizations
- `GET /projects?workspace=<gid>&limit=50&opt_fields=gid,name,privacy_setting,archived` for per-workspace project exposure
- `GET /users/me/teams?organization=<gid>&opt_fields=gid,name` for team memberships in each organization workspace

Severity is High when the token reaches an organization workspace with more than 20 visible projects, Medium when it reaches an organization workspace or has broad project visibility (>5 projects), and Low for single-workspace or empty tokens.

#### Standalone example (Asana)

```bash
printf '%s' '2/12345.../abcdef...' > ./asana.token
kingfisher blast-radius asana ./asana.token --format json > asana.blast-radius.json
```

#### Notes (Asana)

- Asana access tokens do not expose granular scopes. Access follows the underlying user's membership in each workspace, organization, and team.
- `token_details.token_type` is classified from the token prefix (`personal_access_token_v2`, `personal_access_token_v1`, `oauth_or_legacy_pat`, or generic `asana_token`).
- The standalone provider remains available. The current Betterleaks catalog does not expose a
  compatible validated Asana rule for automatic `scan --blast-radius` collection.

### Pinecone (`pinecone`)

- **Credential**: a single Pinecone API key (read from a file for `kingfisher blast-radius pinecone <FILE>`).
- **Token types supported**: API keys accepted by Pinecone's control-plane API with the `Api-Key: <KEY>` header.

Kingfisher performs read-only enumeration against `https://api.pinecone.io` (`X-Pinecone-API-Version: 2025-10`):

- `GET /indexes` for index inventory, dimension, metric, status, deletion-protection state, and serverless cloud/region or pod environment/type
- `GET /collections` for collection inventory in pod-based projects (gracefully skipped on serverless-only projects)

Severity is High for more than 10 visible indexes, Medium for any other nonempty inventory, and Low for an empty inventory. A failed index listing stops the mapping.

#### Standalone example (Pinecone)

```bash
printf '%s' '62b0dbfe-3489-4b79-b850-34d911527c88' > ./pinecone.key
kingfisher blast-radius pinecone ./pinecone.key --format json > pinecone.blast-radius.json
```

#### Notes (Pinecone)

- Upsert and delete permissions are inferred from the API-key role. The mapper
  lists resources and records deletion protection. It never tests write access.
- Recorded during `scan --blast-radius` for validated
  `betterleaks.pinecone-api-key.1` and `betterleaks.pinecone-api-key.2` findings.

## Notes on blast-radius generation during `scan --blast-radius`

- Blast-radius entries are recorded for **validated** findings. A capability may explicitly allow
  a reachable 2xx result when that provider's validator cannot classify it more precisely (the
  current GitLab mappings use this behavior).
- Some providers require extra context that Kingfisher infers from the finding context or validation response (for example, Azure DevOps organization name).
- Betterleaks rules use the native handler and component bindings in
  `crates/kingfisher-rules/data/imported-rules-capabilities.yml` when present.
  Without a native handler, a rule may supply its own `analyze` program.
- Typed validators, selected Veles detectors, and compatible legacy YAML rules
  have separate collection paths. A provider can support standalone mapping
  even when no bundled detector triggers it.
