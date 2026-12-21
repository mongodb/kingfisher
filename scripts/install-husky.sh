#!/usr/bin/env bash
# Install Kingfisher as a Husky pre-commit hook
# Usage: ./install-husky.sh [--uninstall]
set -euo pipefail

DEFAULT_DOCKER_IMAGE="ghcr.io/mongodb/kingfisher:2.23.0@sha256:2e8dd1e9e27f533401824f73626ffb142f405c38cd3977e068dfd48272c4f61d"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'USAGE'
Usage: install-husky.sh [OPTIONS]

Adds Kingfisher to your Husky pre-commit hook.

Options:
  --uninstall    Remove Kingfisher from the Husky pre-commit hook
  --use-docker   Use Docker instead of local binary (no installation needed)
  --auto-install Install the local verified auto-download hook script into Husky
  -h, --help     Show this help message

Environment:
  KINGFISHER_DOCKER_IMAGE  Override the Docker image used with --use-docker.
                           Must include a pinned @sha256:<64-hex> digest.

Requirements:
  - Node.js project with Husky already initialized
  - OR run this script after 'npx husky init'

USAGE
}

UNINSTALL=false
USE_DOCKER=false
AUTO_INSTALL=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uninstall)
      UNINSTALL=true
      shift
      ;;
    --use-docker)
      USE_DOCKER=true
      shift
      ;;
    --auto-install)
      AUTO_INSTALL=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if $USE_DOCKER && $AUTO_INSTALL; then
  echo "Error: --use-docker and --auto-install cannot be combined." >&2
  exit 1
fi

# Find Husky directory
find_husky_dir() {
  if [[ -d ".husky" ]]; then
    echo ".husky"
  elif [[ -d ".config/husky" ]]; then
    echo ".config/husky"
  else
    echo ""
  fi
}

HUSKY_DIR="$(find_husky_dir)"

if [[ -z "$HUSKY_DIR" ]]; then
  echo "Error: Husky directory not found." >&2
  echo "Initialize Husky first with: npx husky init" >&2
  exit 1
fi

PRE_COMMIT="$HUSKY_DIR/pre-commit"
AUTO_SCRIPT_DEST="$HUSKY_DIR/kingfisher-pre-commit-auto.sh"
MARKER="# kingfisher-scan"

DOCKER_IMAGE="${KINGFISHER_DOCKER_IMAGE:-$DEFAULT_DOCKER_IMAGE}"
if $USE_DOCKER && [[ ! "$DOCKER_IMAGE" =~ ^[-a-zA-Z0-9._/:]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "Error: KINGFISHER_DOCKER_IMAGE must be a digest-pinned reference (<image>@sha256:<64-hex>)." >&2
  exit 1
fi

# Determine the scan command
if $USE_DOCKER; then
  # --staged snapshots the Git index via temporary objects in .git/objects, so /src must be writable.
  SCAN_CMD="docker run --rm -v \"\$(pwd)\":/src ${DOCKER_IMAGE} scan /src --staged --quiet --no-update-check"
elif $AUTO_INSTALL; then
  SCAN_CMD='"$(dirname -- "$0")/kingfisher-pre-commit-auto.sh"'
else
  SCAN_CMD='kingfisher scan . --staged --quiet --no-update-check'
fi

uninstall() {
  if [[ -f "$PRE_COMMIT" ]]; then
    # Remove kingfisher lines from pre-commit
    if grep -q "$MARKER" "$PRE_COMMIT"; then
      # Create temp file without kingfisher lines
      local tmpfile
      tmpfile="$(mktemp)"
      grep -vF -- "$MARKER" "$PRE_COMMIT" | grep -vE 'kingfisher scan|ghcr\.io/mongodb/kingfisher|kingfisher:latest|kingfisher-pre-commit-auto|docker run .* scan /src --staged' > "$tmpfile" || true
      mv "$tmpfile" "$PRE_COMMIT"
      chmod +x "$PRE_COMMIT"
      echo "Kingfisher removed from $PRE_COMMIT"
    else
      echo "Kingfisher not found in $PRE_COMMIT"
    fi
  else
    echo "No pre-commit hook found at $PRE_COMMIT"
  fi

  if [[ -f "$AUTO_SCRIPT_DEST" ]]; then
    rm -f "$AUTO_SCRIPT_DEST"
    echo "Removed $AUTO_SCRIPT_DEST"
  fi
}

install() {
  if $AUTO_INSTALL; then
    local auto_script_src="$SCRIPT_DIR/kingfisher-pre-commit-auto.sh"
    if [[ ! -f "$auto_script_src" ]]; then
      echo "Error: Expected reviewed helper script at $auto_script_src." >&2
      echo "Run install-husky.sh from a verified Kingfisher checkout or release archive so kingfisher-pre-commit-auto.sh is installed locally rather than piped from GitHub." >&2
      exit 1
    fi
    command install -m 0755 "$auto_script_src" "$AUTO_SCRIPT_DEST"
    echo "Installed local hook helper to $AUTO_SCRIPT_DEST"
  fi

  # Create pre-commit if it doesn't exist
  if [[ ! -f "$PRE_COMMIT" ]]; then
    cat > "$PRE_COMMIT" <<'EOF'
#!/usr/bin/env sh
. "$(dirname -- "$0")/_/husky.sh"

EOF
    chmod +x "$PRE_COMMIT"
    echo "Created $PRE_COMMIT"
  fi

  # Check if kingfisher is already installed
  if grep -q "$MARKER" "$PRE_COMMIT" 2>/dev/null; then
    echo "Kingfisher is already configured in $PRE_COMMIT"
    return 0
  fi

  # Append kingfisher scan command
  cat >> "$PRE_COMMIT" <<EOF

$MARKER
$SCAN_CMD
EOF

  echo "Kingfisher added to $PRE_COMMIT"

  if ! $USE_DOCKER && ! $AUTO_INSTALL; then
    if ! command -v kingfisher >/dev/null 2>&1; then
      echo ""
      echo "Note: kingfisher is not installed. Install a verified release from:"
      echo "  https://github.com/mongodb/kingfisher/releases"
      echo "  (or with Homebrew: brew install kingfisher)"
      echo ""
      echo "Or re-run this script with --use-docker or --auto-install"
    fi
  fi
}

if $UNINSTALL; then
  uninstall
else
  install
fi
