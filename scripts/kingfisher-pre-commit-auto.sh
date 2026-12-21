#!/usr/bin/env bash
# Kingfisher pre-commit hook with automatic, cryptographically verified binary download
# This script downloads and verifies the appropriate kingfisher release if not already
# cached, then scans staged changes or files selected by the hook runner.
#
# Verification is fail-closed before extraction:
#   - By default, verifies SLSA provenance (multiple.intoto.jsonl) via GitHub CLI (gh).
#   - Alternatively, set KINGFISHER_SHA256=<64-hex> to pin the exact archive SHA-256.
set -euo pipefail

REPO="mongodb/kingfisher"
SIGNER_WORKFLOW="${REPO}/.github/workflows/release.yml"
CACHE_DIR="${KINGFISHER_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/kingfisher}"
SCAN_ARGS=(scan . --staged --quiet --no-update-check)
if [[ "${1:-}" == "--pre-commit-files" ]]; then
  shift
  SCAN_ARGS=(scan --pre-commit-files --quiet --no-update-check)
  # The staged hook's cached binary may predate file selection support.
  CACHE_DIR="$CACHE_DIR/pre-commit-files"
fi
KINGFISHER_BIN="$CACHE_DIR/kingfisher"
VERSION_FILE="$CACHE_DIR/.version"
SHA256_FILE="$CACHE_DIR/.sha256"
TMPDIR_TO_CLEAN=""

cleanup() {
  if [[ -n "$TMPDIR_TO_CLEAN" && -d "$TMPDIR_TO_CLEAN" ]]; then
    rm -rf "$TMPDIR_TO_CLEAN"
  fi
}
trap cleanup EXIT

# Determine the expected version from the pre-commit rev (passed as env var or default to latest)
EXPECTED_VERSION="${KINGFISHER_VERSION:-latest}"
EXPECTED_SHA256="${KINGFISHER_SHA256:-}"

if [[ -n "$EXPECTED_SHA256" ]]; then
  EXPECTED_SHA256="$(printf '%s' "$EXPECTED_SHA256" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$EXPECTED_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Error: KINGFISHER_SHA256 must be a 64-character hex SHA-256 digest." >&2
    exit 1
  fi
fi

if [[ "$EXPECTED_VERSION" != "latest" && ! "$EXPECTED_VERSION" =~ ^v?[0-9A-Za-z._+-]+$ ]]; then
  echo "Error: Invalid KINGFISHER_VERSION '$EXPECTED_VERSION'." >&2
  exit 1
fi

compute_sha256() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$path" | awk '{print tolower($NF)}'
  else
    echo "Error: sha256sum, shasum, or openssl is required to verify KINGFISHER_SHA256." >&2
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

get_platform() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)  platform="linux" ;;
    Darwin) platform="darwin" ;;
    MINGW*|MSYS*|CYGWIN*) platform="windows" ;;
    *) echo "Error: Unsupported OS '$os'" >&2; exit 1 ;;
  esac

  case "$arch" in
    x86_64|amd64)  arch_suffix="x64" ;;
    arm64|aarch64) arch_suffix="arm64" ;;
    *) echo "Error: Unsupported architecture '$arch'" >&2; exit 1 ;;
  esac

  echo "${platform}-${arch_suffix}"
}

download_kingfisher() {
  local platform="$1"
  local version="$2"
  local ext="tgz"

  if [[ "$platform" == windows-* ]]; then
    ext="zip"
  fi

  if [[ -z "$EXPECTED_SHA256" ]] && ! command -v gh >/dev/null 2>&1; then
    echo "Error: Fail-closed verification requires GitHub CLI (gh) for SLSA attestation verification," >&2
    echo "or an explicit KINGFISHER_SHA256=<64-hex> archive digest." >&2
    exit 1
  fi

  local resolved_tag
  if [[ "$version" == "latest" ]]; then
    resolved_tag="$(resolve_latest_tag)"
  else
    # Support both "v2.23.0" and "2.23.0" formats
    if [[ "$version" != v* ]]; then
      resolved_tag="v${version}"
    else
      resolved_tag="$version"
    fi
  fi

  local asset_name="kingfisher-${platform}.${ext}"
  local dl_base="https://github.com/${REPO}/releases/download/${resolved_tag}"
  local download_url="${dl_base}/${asset_name}"

  mkdir -p "$CACHE_DIR"
  TMPDIR_TO_CLEAN="$(mktemp -d)"
  local tmpdir="$TMPDIR_TO_CLEAN"
  local archive_path="$tmpdir/$asset_name"

  echo "Downloading kingfisher (${resolved_tag}) for ${platform}..." >&2

  if ! curl -fLsS --proto '=https' --tlsv1.2 "$download_url" -o "$archive_path"; then
    echo "Error: Failed to download $download_url" >&2
    exit 1
  fi

  if [[ -n "$EXPECTED_SHA256" ]]; then
    echo "Verifying SHA-256 digest of ${asset_name}..." >&2
    local actual_sha256
    actual_sha256="$(compute_sha256 "$archive_path")"
    if [[ "$actual_sha256" != "$EXPECTED_SHA256" ]]; then
      echo "Error: SHA-256 digest mismatch for ${asset_name}!" >&2
      echo "  Expected: ${EXPECTED_SHA256}" >&2
      echo "  Actual:   ${actual_sha256}" >&2
      exit 1
    fi
  else
    local bundle_path="$tmpdir/multiple.intoto.jsonl"
    local bundle_url="${dl_base}/multiple.intoto.jsonl"
    echo "Downloading SLSA provenance bundle for ${resolved_tag}..." >&2
    if ! curl -fLsS --proto '=https' --tlsv1.2 "$bundle_url" -o "$bundle_path"; then
      echo "Error: Failed to download SLSA provenance bundle ${bundle_url}" >&2
      echo "Tip: Set KINGFISHER_SHA256=<64-hex> if using an older release without multiple.intoto.jsonl." >&2
      exit 1
    fi

    echo "Verifying SLSA provenance attestation for ${asset_name}..." >&2
    if ! gh attestation verify "$archive_path" \
      --repo "$REPO" \
      --signer-workflow "$SIGNER_WORKFLOW" \
      --source-ref "refs/tags/${resolved_tag}" \
      --bundle "$bundle_path" >&2; then
      echo "Error: SLSA provenance verification failed for ${asset_name}. Aborting." >&2
      exit 1
    fi
  fi

  if [[ "$ext" == "zip" ]]; then
    unzip -q "$archive_path" -d "$tmpdir"
    local binary_name="kingfisher.exe"
  else
    tar -C "$tmpdir" -xzf "$archive_path"
    local binary_name="kingfisher"
  fi

  if [[ ! -f "$tmpdir/$binary_name" ]]; then
    echo "Error: Binary not found in downloaded archive" >&2
    exit 1
  fi

  chmod 0755 "$tmpdir/$binary_name"
  mv -f "$tmpdir/$binary_name" "$KINGFISHER_BIN"

  # Record verified release tag (and pinned archive digest if specified) without executing the binary
  printf '%s\n' "$resolved_tag" > "$VERSION_FILE"
  if [[ -n "$EXPECTED_SHA256" ]]; then
    printf '%s\n' "$EXPECTED_SHA256" > "$SHA256_FILE"
  else
    rm -f "$SHA256_FILE"
  fi

  echo "Kingfisher ${resolved_tag} installed to $KINGFISHER_BIN" >&2
}

needs_download() {
  # Binary doesn't exist
  if [[ ! -x "$KINGFISHER_BIN" ]]; then
    return 0
  fi

  # If caller pinned an archive SHA-256, require the cache marker to match it
  if [[ -n "$EXPECTED_SHA256" ]]; then
    if [[ ! -f "$SHA256_FILE" ]] || [[ "$(tr -d '[:space:]' < "$SHA256_FILE")" != "$EXPECTED_SHA256" ]]; then
      return 0
    fi
  fi

  # No version tracking - use existing binary for 'latest' (after any SHA-256 check above)
  if [[ "$EXPECTED_VERSION" == "latest" ]]; then
    return 1
  fi

  # Check if version matches exactly
  if [[ -f "$VERSION_FILE" ]]; then
    local installed_version
    installed_version="$(tr -d '\r\n' < "$VERSION_FILE")"
    local expected_normalized="$EXPECTED_VERSION"
    if [[ "$expected_normalized" != v* ]]; then
      expected_normalized="v${expected_normalized}"
    fi
    if [[ "$installed_version" == "$expected_normalized" ]] || [[ "$installed_version" == "kingfisher ${expected_normalized#v}" ]]; then
      return 1
    fi
  fi

  return 0
}

main() {
  local platform
  platform="$(get_platform)"

  if needs_download; then
    download_kingfisher "$platform" "$EXPECTED_VERSION"
  fi

  exec "$KINGFISHER_BIN" "${SCAN_ARGS[@]}" "$@"
}

main "$@"
