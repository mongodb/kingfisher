---
title: "Platform Integrations"
description: "Scan GitHub, GitLab, Azure Repos, Bitbucket, Gitea, Hugging Face, Docker, S3, GCS, Azure Blob Storage, Jira, Confluence, Slack, and Teams for leaked secrets."
---

# Platform Integrations

Use `kingfisher scan <provider>` for remote sources. For example, use
`kingfisher scan s3 bucket-name` in place of the legacy `--s3-bucket` flag.
Check the scope with `--preview` before downloading data. To scan without
sending detected credentials to their providers, add `--no-validate`.
See [environment variables](#environment-variables) for authentication.

## Table of Contents

- [AWS S3](#aws-s3)
- [Google Cloud Storage](#google-cloud-storage)
- [Azure Blob Storage](#azure-blob-storage)
- [Docker](#docker)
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
- [Environment Variables](#environment-variables)

## AWS S3

You can scan S3 objects directly:

```bash
kingfisher scan s3 bucket-name --prefix path/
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

### Examples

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

Docker example:

```bash
docker run --rm \
  -e KF_AWS_KEY=AKIA... \
  -e KF_AWS_SECRET=g5nYW... \
  ghcr.io/mongodb/kingfisher:2.23.0@sha256:2e8dd1e9e27f533401824f73626ffb142f405c38cd3977e068dfd48272c4f61d \
    scan s3 bucket-name
```

## Google Cloud Storage

Use the `gcs` scan subcommand to stream objects directly from Google Cloud Storage. Authentication
uses Application Default Credentials, so you can provide a service-account JSON file via the
`GOOGLE_APPLICATION_CREDENTIALS` environment variable or by passing `--service-account`. Public
buckets work without credentials.

```bash
kingfisher scan gcs bucket-name

# scan a sub-tree inside the bucket
kingfisher scan gcs bucket-name --prefix path/to/data/

# supply a service-account key explicitly
kingfisher scan gcs bucket-name --service-account /path/to/key.json
```

Functional example:
```bash
kingfisher scan gcs cloud-samples-data --prefix "storage/"
```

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

## Docker

Kingfisher first tries to export a locally available image directly through the Docker Engine
API. If that fails, it tries the Docker CLI when available. Registry fallback via OCI
requires confirmed local image absence, or both Docker surfaces being unavailable.
Failed exports and inconclusive local lookups are reported as errors.
Registry pulls and archive scans do not require Docker.
Local image lookup uses a nonempty `DOCKER_HOST` first, then `DOCKER_CONTEXT`, then the
active Docker context.
Contexts requiring TLS certificate material or SSH use the Docker CLI fallback.
TLS environment settings (`DOCKER_TLS`, `DOCKER_TLS_VERIFY`, and `DOCKER_CERT_PATH`)
also use the Docker CLI fallback, which applies Docker's certificate and verification settings.
This requires the Docker CLI, including when `DOCKER_TLS_VERIFY` is present but empty.
Setting a nonempty `DOCKER_API_VERSION` also selects the CLI to honor that version.
Local images require daemon access. Registry credentials apply only to pulls.

Docker API negotiation and inspection wait up to 10 seconds for response headers.
Export requests wait up to 600 seconds for headers. Export streaming, extraction
and Docker CLI operations have no overall timeout. After an API failure the CLI
may repeat the full export.
Docker API export downloads are capped at 4 GiB unless `--unlimited` is set.
Exceeding the limit fails the export without retrying through the CLI.

To use Podman, point `DOCKER_HOST` at its running Docker-compatible API socket
(for rootless Linux, `unix://$XDG_RUNTIME_DIR/podman/podman.sock`). A nonempty `DOCKER_HOST`
takes precedence over `DOCKER_CONTEXT`. Podman socket discovery and a `podman` CLI fallback
are not enabled.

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

### Examples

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

## GitHub

GitHub API reads during discovery and repository-artifact fetching retry HTTP
`5xx`, `429`, and rate-limited `403` responses automatically. Each request allows
up to three retries and, by default, two minutes of total retry waiting.
Set `KF_GITHUB_MAX_RETRY_WAIT_SECS` to adjust the per-request wait budget.
See [GitHub retry behavior](../usage/basic-scanning.md#github) for details. Kingfisher honors
`Retry-After` and exhausted-quota `X-RateLimit-Reset` headers; a cooldown beyond
the remaining wait budget is reported immediately. Without a cooldown header,
server errors use exponential backoff with jitter, and rate limits wait at least
one minute. Authentication and permission errors are not retried.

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

### Monitor public GitHub events for users

Use `--public-events` to scan recent public activity for one or more GitHub
users. Repeat `--user` for multiple actors, or pass `--user-file` with one
username per line. Blank lines and lines beginning with `#` are ignored, and a
leading `@` is accepted.

For `PushEvent`, Kingfisher scans each commit SHA in the event. For branch
creation events, it scans the created branch. For repository creation events,
it scans the whole repository. Set `KF_GITHUB_TOKEN` when possible to raise API
rate limits.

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

Add `--include-gists` to enumerate public gists for each specified user and clone
and scan them with full Git history by default:

```bash
kingfisher scan github --user alice --include-gists --format json
kingfisher scan github --user alice --include-gists --list-only
```

Gists count toward `--repo-clone-limit` and use the same clone and history options
as repositories. `--repo-type` and `--github-exclude` leave gists unchanged.
`--include-gists` requires `--user` or `--user-file` and conflicts with `--public-events`.
Enumeration uses GitHub's [public user gists endpoint](https://docs.github.com/en/rest/gists/gists#list-gists-for-a-user)
and the configured API URL and authentication. Unlike the gist file snapshots
fetched by `--repo-artifacts`, cloned gists include earlier revisions.

### Skip specific GitHub repositories during enumeration

Repeat `--github-exclude` for every repository you want to ignore when scanning
users or organizations. You can provide exact repositories like
`OWNER/REPO` or gitignore-style glob patterns such as `owner/*-archive`
(matching is case-insensitive).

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

- `--api-url <URL>` (on `kingfisher scan github`) — points the
  **enumeration / clone** flow at the custom API root (typically
  `https://ghe.example.com/api/v3/`).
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
  "<your-github-pat>"

# 6. Revoke through a Kingfisher custom rule that defines revocation
kingfisher revoke --rules-path ./custom-rules.yml --rule custom.github.pat \
  --endpoint github=https://ghe.corp.example.com \
  "<your-github-pat>"
```

`--api-url` is the GHE *cloning* root that Kingfisher walks to enumerate
orgs, repos, and contributors. `--endpoint github=…` is the *validator*
root used to live-check discovered tokens. They are usually the same host,
but they're separate flags because some deployments front-load auth (an
SSO portal for repo access vs. a direct API endpoint for token
validation).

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

### Include GitLab snippets and their history

Add `--include-snippets` to include accessible personal snippets for each `--user`
and project snippets from the repositories selected by users or groups:

```bash
kingfisher scan gitlab --user alice --include-snippets --format json
kingfisher scan gitlab --group my-group --include-subgroups --include-snippets --format json
kingfisher scan gitlab --user alice --include-snippets --list-only
```

Snippets are cloned as Git repositories and scanned with full history by default,
including files deleted from the latest revision. Clone and history options apply
to snippets too, and snippets count toward `--repo-clone-limit`. Project exclusions
also exclude that project's snippets; they do not filter personal snippets.
`--repo-type` selects projects, not personal snippets.

Discovery uses the configured GitLab instance's [GraphQL snippets API](https://docs.gitlab.com/api/graphql/reference/#querysnippets)
and `KF_GITLAB_TOKEN` when set. Only snippets visible to that caller are included;
authenticated requests can include private snippets. Snippets without a Git clone
URL are skipped with a warning. This adds historical coverage beyond the project
snippet snapshots fetched by `--repo-artifacts`.

Snippet discovery makes sequential, paginated GraphQL requests for each selected
project. Large groups can take longer to enumerate and consume more API requests.

### Skip specific GitLab projects during enumeration

Repeat `--gitlab-exclude` for every project path you want to ignore when scanning
users or groups. Specify project paths as `group/project` (case-insensitive) or
use gitignore-style glob patterns like `group/**/archive-*` to drop families of
projects across nested subgroups.

```bash
kingfisher scan gitlab --group my-group \
  --gitlab-exclude my-group/huge-project \
  --gitlab-exclude 'my-group/**/archive-*'
```

### Scan remote GitLab repository by URL

A Git URL target by itself clones the project repository. When the URL targets
GitLab and you pass `--include-contributors`, Kingfisher enumerates contributors
and tries to clone **their other public projects** to catch secrets that escape
the main repo. Apply `--repo-clone-limit` to cap the total repos cloned during
this pivot.

**NOTE**: This may cause you to be temporarily rate-limited by GitLab.
Providing a token (`KF_GITLAB_TOKEN`) will provide a higher rate limit.

To include server-side artifacts owned by the project, add `--repo-artifacts`.
Kingfisher will retrieve the project's issues, wiki, and snippets and scan them
for secrets. These extra requests may take longer and require a
`KF_GITLAB_TOKEN` for private projects.

Use `--git-clone-dir` to choose where cloned projects land and `--keep-clones`
to preserve them for later review.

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
enumeration flag with a matching validation endpoint:

- `--api-url <URL>` (on `kingfisher scan gitlab`) — points the
  **enumeration / clone** flow at the custom GitLab root (typically
  `https://gitlab.example.com/`).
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
  "<your-gitlab-pat>"

# 6. Revoke through a Kingfisher custom rule that defines revocation
kingfisher revoke --rules-path ./custom-rules.yml --rule custom.gitlab.pat \
  --endpoint gitlab=https://gitlab.corp.example.com \
  "<your-gitlab-pat>"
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

Repeat `--azure-exclude` to ignore repositories when scanning organizations or projects.
Use identifiers like `ORGANIZATION/PROJECT/REPOSITORY`. Repositories that share the same
name as their project can be excluded with `ORGANIZATION/PROJECT`, and gitignore-style
patterns such as `my-org/*/archive-*` are also supported.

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

Repeat `--gitea-exclude` for each repository you want to ignore when scanning users
or organizations. Accepts `owner/repo` identifiers or gitignore-style glob patterns
like `team/**/archive-*`.

```bash
kingfisher scan gitea --organization my-org \
  --gitea-exclude my-org/legacy-repo \
  --gitea-exclude 'my-org/**/archive-*'
```

### Scan remote Gitea repository by URL

A Git URL target clones the repository and scans its history. Adding `--repo-artifacts`
also clones the repository wiki if one exists. Private repositories and wikis
require `KF_GITEA_TOKEN` (and `KF_GITEA_USERNAME` when cloning via HTTPS).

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

Add `--include-snippets` to clone and scan snippets owned by the selected
workspaces, including personal workspaces selected with `--user`:

```bash
kingfisher scan bitbucket --workspace my-workspace --include-snippets --format json
kingfisher scan bitbucket --user alice --include-snippets --list-only
```

The option also works with `--all-workspaces`. Discovery uses the configured
Bitbucket authentication and includes public snippets plus private snippets the
caller can access. Tokens need snippet read access (`snippet` for OAuth or
`read:snippet:bitbucket` for API tokens), as described in the
[Bitbucket snippets API](https://developer.atlassian.com/cloud/bitbucket/rest/api-group-snippets/).

Snippets use the normal Git clone and history options, with full history scanned
by default. Repository type filters and `--bitbucket-exclude` do not filter
workspace snippets. Bitbucket Server/Data Center does not support this option;
Kingfisher reports an error if it is requested there.

`--project` does not select snippet owners. Use `--workspace`, `--user`, or
`--all-workspaces` for snippet discovery; project-only selections are skipped
with a warning.

### Skip specific Bitbucket repositories during enumeration

Use `--bitbucket-exclude` to ignore repositories while scanning users, workspaces,
or projects. Patterns accept either `owner/repo` (case-insensitive) or
gitignore-style globs such as `workspace/**/archive-*`.

```bash
kingfisher scan bitbucket --workspace my-team \
  --bitbucket-exclude my-team/legacy-repo \
  --bitbucket-exclude 'my-team/**/archive-*'
```

### Scan remote Bitbucket repository by URL

A Git URL target clones the repository and scans its files and history. To inspect
Bitbucket artifacts such as issues, add `--repo-artifacts`. Private artifacts
require credentials (see [Authenticate to Bitbucket](#authenticate-to-bitbucket)).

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

Use one credential set at a time. Kingfisher uses the REST API for discovery and
Git for cloning, so a successful clone alone does not confirm API access.

- **Bearer authentication** — set `KF_BITBUCKET_OAUTH_TOKEN`. It takes precedence
  for REST requests and uses `x-token-auth` as the HTTPS Git username.
- **Access token** — Kingfisher uses the same behavior when it recognizes
  `KF_BITBUCKET_TOKEN` as an access token. Other token formats require
  `KF_BITBUCKET_USERNAME` for REST Basic authentication.
- **Basic authentication** — set `KF_BITBUCKET_USERNAME` with `KF_BITBUCKET_TOKEN`
  or `KF_BITBUCKET_PASSWORD`. Unset any legacy `KF_BITBUCKET_APP_PASSWORD` first.
  Kingfisher checks it before either variable when selecting a REST password.

For Bitbucket Cloud, consult [Atlassian’s API token guide](https://support.atlassian.com/bitbucket-cloud/docs/api-tokens/)
when migrating from app passwords.

### Self-hosted Bitbucket Server

Set `--api-url` to the server's REST endpoint and select a project. For example,
use a server token with a username over HTTPS.

```bash
KF_BITBUCKET_USERNAME="scanner" KF_BITBUCKET_TOKEN="$BITBUCKET_TOKEN" \
  kingfisher scan bitbucket --project SEC \
  --api-url https://bitbucket.example.com/rest/api/1.0/
```

Kingfisher prefers the HTTP/HTTPS clone link returned by the Server API, including links labeled
`http` whose URL uses HTTPS. This allows token- or password-authenticated HTTPS cloning without
requiring an SSH key when the API also returns an SSH clone link.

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

**Migration note:** Jira API requests no longer follow HTTP redirects, including
same-origin redirects, to avoid forwarding credentials to unintended endpoints.
If a reverse proxy redirects the site root to a context path (for example, a 302
from `/` to `/jira`), set `--url` to the final canonical URL including that context
path. Redirects to login pages instead require correcting credentials or access.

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

Use the full `*.atlassian.net` site URL for `--url`. Kingfisher detects Jira
Cloud from the hostname and automatically issues JQL searches against the
enhanced `/rest/api/3/search/jql` endpoint instead of the legacy
`/rest/api/2/search` endpoint, which Atlassian has removed for Cloud sites.

Jira Cloud API tokens authenticate with HTTP Basic auth (account email +
token), not a bearer token. Set `KF_JIRA_USER` to your Jira Cloud account
email alongside `KF_JIRA_TOKEN` to switch Kingfisher to Basic auth:

```bash
KF_JIRA_USER="user@example.com" KF_JIRA_TOKEN="token" \
  kingfisher scan jira --url https://example.atlassian.net \
    --jql "project = TEST AND status = Open" \
    --max-results 500
```

Generate the API token from
[id.atlassian.com](https://id.atlassian.com/manage-profile/security/api-tokens).
Jira Server/Data Center Personal Access Tokens keep working as a bearer
token when `KF_JIRA_USER` is unset.

Scoped Cloud API tokens only work through the Atlassian API gateway
(`--url https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3`). Findings then link to the site
address that `/rest/api/3/serverInfo` reports instead of the gateway, so the links open in a
browser; with any other `--url` they keep using it.

Searches request `fields=*all`, so issue descriptions and custom text fields
are scanned on both Cloud and Server/Data Center. Jira Cloud's search endpoint
returns only `id`, `key`, `summary`, and `status` when `fields` is left unset,
which would silently exclude descriptions from the scan.

`--max-results` is a total, not a page size: searches page through results
100 issues at a time until that many issues have been collected, following
Jira Cloud's cursor or Server/Data Center's offset as appropriate.

Pass `--all` instead of `--max-results` to keep paging for as long as Jira
returns issues, stopping only on the last page:

```bash
KF_JIRA_USER="user@example.com" KF_JIRA_TOKEN="token" \
  kingfisher scan jira --url https://example.atlassian.net \
    --jql "project = TEST" \
    --all
```

`kingfisher scan confluence --all` does the same for CQL queries. The two
flags are mutually exclusive.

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

Use the base URL of your Confluence site for `--url`. Kingfisher
automatically adds `/rest/api` to the end, so `https://example.com/wiki` and
`https://example.com` both work depending on your server configuration. For
Confluence Cloud, pass the site URL as-is (`--url https://example.atlassian.net`):
Cloud serves its API under a `/wiki` context path, and Kingfisher adds that
segment for `*.atlassian.net` hosts, so both that form and the explicit
`https://example.atlassian.net/wiki` work. Also set `KF_CONFLUENCE_USER` to your
Cloud account email — Confluence Cloud API tokens require Basic auth, not a
bearer token. Kingfisher paginates results
by following the server-issued `next` link rather than an offset, since
Confluence Cloud removed offset-based (`start`) pagination for this endpoint.
Through the Atlassian API gateway (`https://api.atlassian.com/ex/confluence/<cloudId>/wiki`) that
scoped API tokens require, findings link to the browser address the server reports
(`_links.base`) so the links open; with any other `--url` they keep using it.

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

## Slack

### Scan Slack messages and files matching a search query

```bash
KF_SLACK_TOKEN="<your-slack-user-token>" kingfisher scan slack "from:username has:link" \
    --max-results 1000

KF_SLACK_TOKEN="<your-slack-user-token>" kingfisher scan slack "akia" \
    --max-results 1000
```

Kingfisher applies the query to both Slack message search and file search, then downloads matching
files that Slack exposes through an authenticated private URL. `--max-results` applies separately to
messages and files. The token must be a user token with the `search:read` and `files:read` scopes.
Bot tokens (those beginning with `xoxb-`) cannot call the Slack search API.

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

## Postman

Set `KF_POSTMAN_TOKEN` or `POSTMAN_API_KEY` in your environment. Kingfisher
uses the first nonempty value in that order and sends it as `X-Api-Key`.
It scans the JSON returned by the Postman API, including collection scripts,
saved responses and any environment values in the response. A masked field
in the UI may still have a value in that JSON.

### Scan resources across accessible workspaces

```bash
kingfisher scan postman --all --max-results 500 --redact --format json
```

`--all` selects workspaces the API key can list. The default `--max-results 100`
caps the **total** number of downloaded resources, including workspace records,
collections, environments, mocks and monitors. A large list of workspaces can
use the entire budget before collections are fetched. Increase the limit or
narrow the scope. Use explicit selectors separately from `--all`.

### Scan a specific workspace (by ID or web URL)

```bash
kingfisher scan postman \
    --workspace 11111111-2222-3333-4444-555555555555

kingfisher scan postman \
    --workspace https://www.postman.com/team-handle/workspace/abc-uid-123
```

### Scan a single collection or environment

```bash
kingfisher scan postman \
    --collection 12345678-abcd-efgh-ijkl-mnopqrstuvwx

kingfisher scan postman \
    --environment 12345678-abcd-efgh-ijkl-mnopqrstuvwx
```

### Include mocks and monitors

Mocks and monitors are scanned only when explicitly requested (they are lower-yield surfaces):

```bash
kingfisher scan postman --all \
    --include-mocks-monitors
```

### Self-hosted / enterprise endpoint

```bash
kingfisher scan postman --all \
    --api-url https://postman.internal.example.com/
```

Only use an API endpoint you trust with the key. Kingfisher scans resources
returned by that API. Local-only values and Vault secrets absent from the
response are outside the scan.

## Environment Variables

| Variable          | Purpose                      |
| ----------------- | ---------------------------- |
| `KF_GITHUB_TOKEN` | GitHub personal access token or pre-minted App installation token |
| `KF_GITHUB_MAX_RETRY_WAIT_SECS` | Retry wait budget per GitHub discovery or artifact read in seconds (default `120`) |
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
| `KF_BITBUCKET_TOKEN` | Bitbucket access token or server token |
| `KF_BITBUCKET_USERNAME` | Username for Bitbucket Basic authentication |
| `KF_BITBUCKET_PASSWORD` | Password for Bitbucket Basic authentication |
| `KF_BITBUCKET_APP_PASSWORD` | Legacy password variable. Clear it when switching credentials |
| `KF_BITBUCKET_OAUTH_TOKEN` | Explicit Bitbucket bearer token |
| `KF_HUGGINGFACE_TOKEN` | Hugging Face access token for API enumeration and git cloning |
| `KF_HUGGINGFACE_USERNAME` | Optional username for Hugging Face git operations (defaults to `hf_user`) |
| `KF_JIRA_TOKEN`   | Jira API token               |
| `KF_JIRA_USER`    | Jira account email; when set, sends `KF_JIRA_TOKEN` as Basic auth (required for Jira Cloud API tokens) |
| `KF_CONFLUENCE_TOKEN` | Confluence API token      |
| `KF_CONFLUENCE_USER` | Confluence account email; when set, sends `KF_CONFLUENCE_TOKEN` as Basic auth (required for Confluence Cloud API tokens) |
| `KF_SLACK_TOKEN`  | Slack API token              |
| `KF_TEAMS_TOKEN`  | Microsoft Graph API token for Teams message search |
| `KF_POSTMAN_TOKEN` / `POSTMAN_API_KEY` | Postman API key (sent as `X-Api-Key`) for workspace, collection, and environment scanning |
| `GOOGLE_APPLICATION_CREDENTIALS` | Application Default Credentials file for GCS |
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
# Jira Cloud API tokens additionally require the account email:
export KF_JIRA_USER="user@example.com"
```

To authenticate Confluence requests:
```bash
export KF_CONFLUENCE_TOKEN="token"
# Required with a Confluence Cloud API token
export KF_CONFLUENCE_USER="user@example.com"
```

Some providers allow anonymous public repository scans. Discovery, private repositories and additional artifacts may require authentication.
