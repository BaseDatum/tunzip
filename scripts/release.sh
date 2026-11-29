#!/usr/bin/env bash
# Bump the workspace version in Cargo.toml, commit, and create a local git tag.
# Never pushes to any remote.
#
# Usage:
#   ./scripts/release.sh <version> [--dry-run] [--no-tag]
#
# Examples:
#   ./scripts/release.sh 0.2.0
#   ./scripts/release.sh v0.2.0-rc.1 --dry-run
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DRY_RUN=0
NO_TAG=0
RAW_VERSION=""

usage() {
  sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --no-tag)  NO_TAG=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*)        echo "error: unknown option: $1" >&2; usage; exit 1 ;;
    *)
      if [[ -n "$RAW_VERSION" ]]; then
        echo "error: unexpected extra argument: $1" >&2
        usage
        exit 1
      fi
      RAW_VERSION="$1"
      shift
      ;;
  esac
done

if [[ -z "$RAW_VERSION" ]]; then
  usage
  exit 1
fi

VERSION="${RAW_VERSION#v}"
TAG="v${VERSION}"

if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "error: invalid semver version '$RAW_VERSION' (expected X.Y.Z or X.Y.Z-prerelease)" >&2
  exit 1
fi

CURRENT_VERSION="$(awk '
  /^\[workspace\.package\]/ { in_ws = 1; next }
  /^\[/ && in_ws { in_ws = 0 }
  in_ws && /^[[:space:]]*version[[:space:]]*=/ {
    sub(/^[^"]*"/, "")
    sub(/".*$/, "")
    print
    exit
  }
' Cargo.toml)"

if [[ -z "$CURRENT_VERSION" ]]; then
  echo "error: could not read [workspace.package].version from Cargo.toml" >&2
  exit 1
fi

if [[ "$VERSION" == "$CURRENT_VERSION" ]]; then
  echo "error: Cargo.toml is already at version $VERSION" >&2
  exit 1
fi

if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
  echo "error: tag ${TAG} already exists locally" >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
    echo "error: working tree has uncommitted changes; commit or stash them first" >&2
    git status --short --untracked-files=no >&2
    exit 1
  fi
fi

echo "==> release bump: ${CURRENT_VERSION} -> ${VERSION} (tag: ${TAG})"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "    [dry-run] would update [workspace.package].version in Cargo.toml to \"${VERSION}\""
  echo "    [dry-run] would refresh Cargo.lock via cargo update --workspace --offline"
  echo "    [dry-run] would commit Cargo.toml (+ Cargo.lock if changed) with message: release: ${TAG}"
  if [[ "$NO_TAG" -eq 0 ]]; then
    echo "    [dry-run] would create annotated tag: ${TAG}"
  fi
  echo "    [dry-run] no files were modified and nothing was pushed"
  exit 0
fi

TMP_TOML="$(mktemp "${ROOT}/.Cargo.toml.XXXXXX")"
trap 'rm -f "$TMP_TOML"' EXIT

awk -v new_ver="$VERSION" '
  BEGIN { in_ws = 0; updated = 0 }
  /^\[workspace\.package\]/ { in_ws = 1; print; next }
  /^\[/ && in_ws { in_ws = 0 }
  in_ws && !updated && /^[[:space:]]*version[[:space:]]*=/ {
    print "version = \"" new_ver "\""
    updated = 1
    next
  }
  { print }
  END { if (!updated) exit 1 }
' Cargo.toml >"$TMP_TOML"

mv "$TMP_TOML" Cargo.toml
trap - EXIT

if [[ -f Cargo.lock ]] && command -v cargo >/dev/null 2>&1; then
  echo "==> refreshing Cargo.lock"
  cargo update --workspace --offline >/dev/null 2>&1 \
    || cargo update --workspace >/dev/null 2>&1 \
    || echo "warning: could not refresh Cargo.lock automatically; run 'cargo update --workspace' before pushing" >&2
fi

STAGE_FILES=(Cargo.toml)
if [[ -f Cargo.lock ]] && ! git diff --quiet -- Cargo.lock; then
  STAGE_FILES+=(Cargo.lock)
fi

git add -- "${STAGE_FILES[@]}"
git commit -m "release: ${TAG}"

if [[ "$NO_TAG" -eq 0 ]]; then
  git tag -a "${TAG}" -m "Release ${TAG}"
fi

BRANCH="$(git rev-parse --abbrev-ref HEAD)"
echo
echo "done: prepared ${TAG} locally (not pushed)"
echo "next steps:"
echo "  git show --stat ${TAG}"
echo "  git push origin ${BRANCH}"
if [[ "$NO_TAG" -eq 0 ]]; then
  echo "  git push origin ${TAG}"
fi
