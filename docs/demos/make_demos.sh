#!/usr/bin/env bash
# Generate the usage demos from a temporary Git history and a synthetic access map.
set -eu -o pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
work="$PWD"
mkdir -p demo/ci demo/config home
(
    # Isolate Git configuration, hooks and identity from the caller's repositories.
    unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
    export GIT_AUTHOR_NAME="Demo Developer" GIT_AUTHOR_EMAIL=dev@example.org
    export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
    git -C demo init -q -b main --template=
    # Give the reporter an HTTPS origin for file permalinks. Nothing is pushed or fetched.
    git -C demo remote add origin https://git.example/acme/demo.git
    # Assemble the synthetic credentials only inside this temporary repository.
    printf 'PACKAGE=demo\nGITHUB_TOKEN=ghp_%s\n' 'k2j8VmQ6hN3rR7pLsV4tyF9uWe3mX5qD8aKt' > demo/ci/publish.env
    printf 'GITHUB_TOKEN=github_pat_%s\n' '2b7RzK4dY9qTwL1hV5sJn8uFhM3xyD6avW2cE9rqX0pNb74Sk8GsvU1oP6tQ3Bm9Yw5af4iKj2cR7L8XhJ' > demo/config/build.env
    printf 'OP_SECRET_KEY=A3-%s\n' 'ND72XK-R87N2C-Z8FS6-XQ3B4-J9MV6-K25LP' > demo/config/vault.env
    printf 'AWS_BEARER_TOKEN_BEDROCK=bedrock-api-key-%s\n' 'YmVkcm9jay5hbWF6b25hd3MuY29t-DEMO' > demo/config/aws.env
    # Omit project_id and client_email so validation fails before signing or making a request.
    printf '{"type":"service_account","private_key":"-----BEGIN %s-----DEMO ONLY","auth_provider_x509_cert_url":"https://example.invalid/cert"}\n' \
        'PRIVATE KEY' > demo/config/gcp.json
    git -C demo add ci config
    export GIT_AUTHOR_DATE=2026-10-07T12:30:00Z GIT_COMMITTER_DATE=2026-10-07T12:30:00Z
    git -C demo commit -qm 'Configure demo integrations'
    printf 'PACKAGE=demo\n' > demo/ci/publish.env
    printf 'REPO=demo\n' > demo/config/build.env
    printf 'OP_ACCOUNT=example\n' > demo/config/vault.env
    printf 'AWS_REGION=us-east-1\n' > demo/config/aws.env
    printf '{}\n' > demo/config/gcp.json
    export GIT_AUTHOR_DATE=2026-10-08T11:00:00Z GIT_COMMITTER_DATE=2026-10-08T11:00:00Z
    git -C demo commit -qam 'Remove demo credentials'
)

# Exercise the built-in validators against a local mock, without opening a browser.
node "$here/scan-demo.mjs"
tail -n 14 report.pretty > summary.txt
grep -q 'Successful Validations.*: 2$' summary.txt

# Use a clean shell so the user's prompt and local paths stay out of the recording.
for tape in kingfisher-usage-01 kingfisher-usage-access-map-01; do
    env -i PATH="$PATH" HOME="$work/home" LANG=en_US.UTF-8 SHELL=/bin/bash \
        vhs "$here/$tape.tape"
done
node "$here/record.mjs"
cp triager-overview.jpg blast-radius-investigation.jpg blast-radius-map.jpg "$here/../assets/screenshots/"
cp access-map.png "$here/../access-map.png"
cp findings.png "$here/findings-thumbnail.png"
cp usage.gif "$here/../kingfisher-usage-01.gif"
cp access.gif "$here/../kingfisher-usage-access-map-01.gif"
cp access.mp4 "$here/../kingfisher-usage-access-map-02.mp4"
