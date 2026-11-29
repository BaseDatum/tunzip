#!/usr/bin/env bash
# Render packaging/homebrew/tunzip.rb.tmpl from SHA256SUMS and optionally bump
# Formula/tunzip.rb in BaseDatum/homebrew-tap.
#
# Usage:
#   ./scripts/bump-homebrew-tap.sh --version <ver> --checksums <SHA256SUMS> [options]
#
# Options:
#   --version <ver>       Release version without leading 'v' (default: Cargo.toml)
#   --checksums <path>    Path to SHA256SUMS file (required)
#   --base-url <url>      Base download URL (default: GitHub Releases for v<ver>)
#   --tap-repo <url>      Tap git URL (default: $TUNZIP_TAP_REPO; empty skips push)
#   --out <path>          Write rendered Formula/tunzip.rb to this path as well
#   --dry-run             Render and verify only; do not clone, commit, or push
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMPL="$ROOT/packaging/homebrew/tunzip.rb.tmpl"

VERSION=""
CHECKSUMS=""
BASE_URL=""
TAP_REPO="${TUNZIP_TAP_REPO:-}"
OUT_PATH=""
DRY_RUN=0

usage() {
  sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
}

read_workspace_version() {
  awk '
    /^\[workspace\.package\]/ { in_ws = 1; next }
    /^\[/ && in_ws { in_ws = 0 }
    in_ws && /^[[:space:]]*version[[:space:]]*=/ {
      sub(/^[^"]*"/, "")
      sub(/".*$/, "")
      print
      exit
    }
  ' "$ROOT/Cargo.toml"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)   VERSION="${2:-}"; shift 2 ;;
    --checksums) CHECKSUMS="${2:-}"; shift 2 ;;
    --base-url)  BASE_URL="${2:-}"; shift 2 ;;
    --tap-repo)  TAP_REPO="${2:-}"; shift 2 ;;
    --out)       OUT_PATH="${2:-}"; shift 2 ;;
    --dry-run)   DRY_RUN=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           echo "error: unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

[[ -n "$VERSION" ]] || VERSION="$(read_workspace_version)"
VERSION="${VERSION#v}"
[[ -n "$VERSION" ]] || { echo "error: could not determine version" >&2; exit 1; }
[[ -n "$CHECKSUMS" && -f "$CHECKSUMS" ]] || { echo "error: --checksums file is required" >&2; exit 1; }
[[ -f "$TMPL" ]] || { echo "error: template missing: $TMPL" >&2; exit 1; }

if [[ -z "$BASE_URL" ]]; then
  BASE_URL="https://github.com/BaseDatum/tunzip/releases/download/v${VERSION}"
fi
BASE_URL="${BASE_URL%/}"

sha_of() {
  local name="$1"
  awk -v f="$name" '$2 == f { print $1; exit }' "$CHECKSUMS"
}

require_sha() {
  local target="$1"
  local file="tunzip-${VERSION}-${target}.tar.gz"
  local sha
  sha="$(sha_of "$file")"
  if [[ -z "$sha" ]]; then
    echo "error: missing checksum for $file in $CHECKSUMS" >&2
    exit 1
  fi
  printf '%s' "$sha"
}

SHA_MACOS_ARM="$(require_sha aarch64-apple-darwin)"
SHA_MACOS_X86="$(require_sha x86_64-apple-darwin)"
SHA_LINUX_ARM="$(require_sha aarch64-unknown-linux-musl)"
SHA_LINUX_X86="$(require_sha x86_64-unknown-linux-musl)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

RENDERED="$WORK/tunzip.rb"
sed \
  -e "s|@VERSION@|${VERSION}|g" \
  -e "s|@BASE_URL@|${BASE_URL}|g" \
  -e "s|@SHA_MACOS_ARM@|${SHA_MACOS_ARM}|g" \
  -e "s|@SHA_MACOS_X86@|${SHA_MACOS_X86}|g" \
  -e "s|@SHA_LINUX_ARM@|${SHA_LINUX_ARM}|g" \
  -e "s|@SHA_LINUX_X86@|${SHA_LINUX_X86}|g" \
  "$TMPL" >"$RENDERED"

if grep -q '@[A-Z0-9_]*@' "$RENDERED"; then
  echo "error: unreplaced placeholder left in rendered formula" >&2
  grep -n '@[A-Z0-9_]*@' "$RENDERED" >&2
  exit 1
fi

if [[ -n "$OUT_PATH" ]]; then
  mkdir -p "$(dirname "$OUT_PATH")"
  cp "$RENDERED" "$OUT_PATH"
  echo "==> rendered formula to $OUT_PATH"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "==> dry run: rendered Formula/tunzip.rb:"
  cat "$RENDERED"
  exit 0
fi

if [[ -z "$TAP_REPO" ]]; then
  echo "==> tap repo not configured; skipping Homebrew tap push"
  exit 0
fi

echo "==> cloning $TAP_REPO"
TAP_DIR="$WORK/tap"
git clone --quiet --depth 1 "$TAP_REPO" "$TAP_DIR"
mkdir -p "$TAP_DIR/Formula"
cp "$RENDERED" "$TAP_DIR/Formula/tunzip.rb"

if [[ -z "$(git -C "$TAP_DIR" status --porcelain)" ]]; then
  echo "==> Formula/tunzip.rb is already up to date for tunzip $VERSION"
  exit 0
fi

if command -v brew >/dev/null 2>&1; then
  echo "==> auditing Formula/tunzip.rb with brew"
  INSTALLED="$(brew --repo basedatum/homebrew-tap 2>/dev/null || true)"
  if [[ ! -d "${INSTALLED:-}/Formula" ]]; then
    brew tap basedatum/tap "$TAP_REPO" >/dev/null
    INSTALLED="$(brew --repo basedatum/homebrew-tap)"
  fi
  BACKUP="$WORK/prev-tunzip.rb"
  HAD_PREV=0
  if [[ -f "$INSTALLED/Formula/tunzip.rb" ]]; then
    cp "$INSTALLED/Formula/tunzip.rb" "$BACKUP"
    HAD_PREV=1
  fi
  restore_tap() {
    if [[ "$HAD_PREV" -eq 1 ]]; then
      cp "$BACKUP" "$INSTALLED/Formula/tunzip.rb"
    else
      rm -f "$INSTALLED/Formula/tunzip.rb"
    fi
  }
  cp "$TAP_DIR/Formula/tunzip.rb" "$INSTALLED/Formula/tunzip.rb"
  AUDIT_OK=1
  if ! brew style --formula basedatum/tap/tunzip \
    || ! brew audit --strict --online --formula basedatum/tap/tunzip; then
    AUDIT_OK=0
  fi
  restore_tap
  if [[ "$AUDIT_OK" -ne 1 ]]; then
    echo "error: brew style/audit failed; Homebrew tap was NOT updated" >&2
    exit 1
  fi
else
  echo "==> brew not found; skipping brew style/audit"
fi

(
  cd "$TAP_DIR"
  git add Formula/tunzip.rb
  git commit --quiet -m "tunzip ${VERSION}"
  git push --quiet
)
echo "==> pushed Formula/tunzip.rb for tunzip ${VERSION}"
