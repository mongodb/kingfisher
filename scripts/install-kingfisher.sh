#!/usr/bin/env bash
set -euo pipefail

REPO="mongodb/kingfisher"
SIGNER_WORKFLOW="${REPO}/.github/workflows/release.yml"
DEFAULT_INSTALL_DIR="$HOME/.local/bin"
TAG=""
EXPECTED_SHA256="${KINGFISHER_SHA256:-}"

usage() {
  cat <<'USAGE'
Usage: install-kingfisher.sh [OPTIONS] [INSTALL_DIR]

Downloads, cryptographically verifies, and installs a Kingfisher release for
Linux or macOS into INSTALL_DIR (default: ~/.local/bin).

Verification is fail-closed before extraction:
  - By default, verifies the archive's SLSA build provenance attestation
    (multiple.intoto.jsonl) using GitHub CLI (gh attestation verify).
  - Alternatively, pass --sha256 <64-hex> (or set KINGFISHER_SHA256) to verify
    against a caller-pinned SHA-256 archive digest without requiring gh.

Requirements: curl, tar, and either gh (default) or sha256sum/shasum (with --sha256)

Options:
  -t, --tag TAG        Install a specific release tag (e.g., v2.23.0).
  -s, --sha256 SHA256  Verify the downloaded archive against an expected SHA-256 hex digest.
  -h, --help           Show this help message.
USAGE
}

compute_sha256() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$path" | awk '{print tolower($NF)}'
  else
    echo "Error: sha256sum, shasum, or openssl is required to verify --sha256." >&2
    exit 1
  fi
}

resolve_latest_tag() {
  local effective_url resolved_tag
  if ! effective_url="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"; then
    echo "Error: Failed to resolve latest release tag for ${REPO}." >&2
    exit 1
  fi
  resolved_tag="${effective_url##*/}"
  if [[ ! "$resolved_tag" =~ ^v[0-9A-Za-z._+-]+$ ]]; then
    echo "Error: Could not determine a valid release tag from redirect URL '${effective_url}'." >&2
    exit 1
  fi
  printf '%s\n' "$resolved_tag"
}

INSTALL_DIR="$DEFAULT_INSTALL_DIR"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -t|--tag)
      if [[ -z "${2-}" ]]; then
        echo "Error: --tag requires a value." >&2
        usage
        exit 1
      fi
      TAG="$2"
      shift 2
      ;;
    -s|--sha256)
      if [[ -z "${2-}" ]]; then
        echo "Error: --sha256 requires a value." >&2
        usage
        exit 1
      fi
      EXPECTED_SHA256="$2"
      shift 2
      ;;
    -*)
      echo "Error: Unknown option '$1'." >&2
      usage
      exit 1
      ;;
    *)
      if [[ "$INSTALL_DIR" != "$DEFAULT_INSTALL_DIR" ]]; then
        echo "Error: INSTALL_DIR specified multiple times." >&2
        usage
        exit 1
      fi
      INSTALL_DIR="$1"
      shift
      ;;
  esac
done

if [[ -n "$TAG" && ! "$TAG" =~ ^[0-9A-Za-z._+-]+$ ]]; then
  echo "Error: Invalid release tag '$TAG'." >&2
  exit 1
fi

if [[ -n "$EXPECTED_SHA256" ]]; then
  EXPECTED_SHA256="$(printf '%s' "$EXPECTED_SHA256" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$EXPECTED_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Error: --sha256 / KINGFISHER_SHA256 must be a 64-character hex SHA-256 digest." >&2
    exit 1
  fi
fi

# deps
command -v curl >/dev/null 2>&1 || { echo "Error: curl is required." >&2; exit 1; }
command -v tar  >/dev/null 2>&1 || { echo "Error: tar is required."  >&2; exit 1; }

if [[ -z "$EXPECTED_SHA256" ]] && ! command -v gh >/dev/null 2>&1; then
  echo "Error: Fail-closed verification requires GitHub CLI (gh) for SLSA attestation verification," >&2
  echo "or an explicit --sha256 <64-hex> / KINGFISHER_SHA256 archive digest." >&2
  exit 1
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)  platform="linux"  ;;
  Darwin) platform="darwin" ;;
  *) echo "Error: Unsupported OS '$OS' (Linux/macOS only)." >&2; exit 1 ;;
esac

case "$ARCH" in
  x86_64|amd64)  arch_suffix="x64"   ;;
  arm64|aarch64) arch_suffix="arm64" ;;
  *) echo "Error: Unsupported arch '$ARCH' (x86_64/amd64, arm64/aarch64 only)." >&2; exit 1 ;;
esac

asset_name="kingfisher-${platform}-${arch_suffix}.tgz"
: "${asset_name:?internal error: asset_name not set}"  # guard for set -u

if [[ -n "$TAG" ]]; then
  resolved_tag="$TAG"
else
  resolved_tag="$(resolve_latest_tag)"
fi

dl_base="https://github.com/${REPO}/releases/download/${resolved_tag}"
download_url="${dl_base}/${asset_name}"

tmpdir="$(mktemp -d)"
cleanup() { rm -rf "$tmpdir"; }
trap cleanup EXIT

archive_path="$tmpdir/$asset_name"

echo "Downloading release ${resolved_tag}: ${asset_name} …"
# -f: fail on HTTP errors (e.g., 404 if asset missing)
if ! curl -fLsS --proto '=https' --tlsv1.2 "${download_url}" -o "$archive_path"; then
  echo "Error: Failed to download ${download_url}" >&2
  echo "Tip: Ensure release ${resolved_tag} includes '${asset_name}'." >&2
  exit 1
fi

if [[ -n "$EXPECTED_SHA256" ]]; then
  echo "Verifying SHA-256 digest of ${asset_name} …"
  actual_sha256="$(compute_sha256 "$archive_path")"
  if [[ "$actual_sha256" != "$EXPECTED_SHA256" ]]; then
    echo "Error: SHA-256 digest mismatch for ${asset_name}!" >&2
    echo "  Expected: ${EXPECTED_SHA256}" >&2
    echo "  Actual:   ${actual_sha256}" >&2
    exit 1
  fi
else
  bundle_path="$tmpdir/multiple.intoto.jsonl"
  bundle_url="${dl_base}/multiple.intoto.jsonl"
  echo "Downloading SLSA provenance bundle for ${resolved_tag} …"
  if ! curl -fLsS --proto '=https' --tlsv1.2 "${bundle_url}" -o "$bundle_path"; then
    echo "Error: Failed to download SLSA provenance bundle ${bundle_url}" >&2
    echo "Tip: Pass --sha256 <64-hex> if installing an older release without multiple.intoto.jsonl." >&2
    exit 1
  fi

  echo "Verifying SLSA provenance attestation for ${asset_name} …"
  if ! gh attestation verify "$archive_path" \
    --repo "$REPO" \
    --signer-workflow "$SIGNER_WORKFLOW" \
    --source-ref "refs/tags/${resolved_tag}" \
    --bundle "$bundle_path"; then
    echo "Error: SLSA provenance verification failed for ${asset_name}. Aborting installation." >&2
    exit 1
  fi
fi

echo "Extracting archive…"
tar -C "$tmpdir" -xzf "$archive_path"

if [[ ! -f "$tmpdir/kingfisher" ]]; then
  echo "Error: Extracted archive did not contain the 'kingfisher' binary." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 "$tmpdir/kingfisher" "$INSTALL_DIR/kingfisher"

printf 'Kingfisher %s installed to: %s/kingfisher\n\n' "$resolved_tag" "$INSTALL_DIR"
if ! command -v kingfisher >/dev/null 2>&1; then
  printf 'Add this to your shell config if %s is not on PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
fi
