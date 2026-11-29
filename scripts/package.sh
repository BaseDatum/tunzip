#!/usr/bin/env bash
# Package a built tunzip binary into a release archive with README + LICENSE files,
# and generate/update SHA256SUMS.
#
# Usage:
#   ./scripts/package.sh <target> [binary_path]
#   ./scripts/package.sh --checksums [dist_dir]
#
# Environment:
#   TUNZIP_DIST_DIR  Output directory (default: target/release/dist)
#   TUNZIP_BIN       Explicit path to built tunzip binary (alternative to arg 2)
#   TUNZIP_VERSION   Override version (default: workspace.package.version in Cargo.toml)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${TUNZIP_DIST_DIR:-$ROOT/target/release/dist}"

usage() {
  cat <<'EOF' >&2
Usage:
  scripts/package.sh <target> [binary_path]
  scripts/package.sh --checksums [dist_dir]

Examples:
  scripts/package.sh aarch64-apple-darwin
  scripts/package.sh x86_64-unknown-linux-musl target/x86_64-unknown-linux-musl/release/tunzip
  scripts/package.sh --checksums target/release/dist
EOF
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

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

write_checksums() {
  local dir="$1"
  [[ -d "$dir" ]] || { echo "error: dist directory does not exist: $dir" >&2; exit 1; }

  local tmp
  tmp="$(mktemp "${dir%/}/.SHA256SUMS.XXXXXX")"
  trap 'rm -f "$tmp"' RETURN

  local files=()
  while IFS= read -r f; do
    [[ -n "$f" ]] && files+=("$f")
  done < <(
    cd "$dir"
    LC_ALL=C ls -1 -- tunzip-*.tar.gz tunzip-*.zip 2>/dev/null || true
  )

  if [[ ${#files[@]} -eq 0 ]]; then
    echo "error: no tunzip-*.tar.gz or tunzip-*.zip archives found in $dir" >&2
    exit 1
  fi

  local f hash
  for f in "${files[@]}"; do
    hash="$(sha256_file "$dir/$f")"
    printf '%s  %s\n' "$hash" "$f" >>"$tmp"
  done

  mv "$tmp" "$dir/SHA256SUMS"
  trap - RETURN
  echo "==> wrote $dir/SHA256SUMS (${#files[@]} archive(s))"
  cat "$dir/SHA256SUMS"
}

if [[ $# -lt 1 ]]; then
  usage
  exit 1
fi

if [[ "$1" == "--help" || "$1" == "-h" ]]; then
  usage
  exit 0
fi

if [[ "$1" == "--checksums" ]]; then
  write_checksums "${2:-$DIST_DIR}"
  exit 0
fi

TARGET="$1"
BIN_PATH="${2:-${TUNZIP_BIN:-}}"
VERSION="${TUNZIP_VERSION:-$(read_workspace_version)}"

if [[ -z "$VERSION" ]]; then
  echo "error: could not read [workspace.package].version from $ROOT/Cargo.toml" >&2
  exit 1
fi

case "$TARGET" in
  *-windows-*)
    IS_WINDOWS=1
    BIN_NAME="tunzip.exe"
    ARCHIVE_EXT="zip"
    ;;
  *)
    IS_WINDOWS=0
    BIN_NAME="tunzip"
    ARCHIVE_EXT="tar.gz"
    ;;
esac

if [[ -z "$BIN_PATH" ]]; then
  if [[ -f "$ROOT/target/$TARGET/release/$BIN_NAME" ]]; then
    BIN_PATH="$ROOT/target/$TARGET/release/$BIN_NAME"
  elif [[ -f "$ROOT/target/release/$BIN_NAME" ]]; then
    BIN_PATH="$ROOT/target/release/$BIN_NAME"
  else
    echo "error: binary not found for target '$TARGET'" >&2
    echo "  checked: $ROOT/target/$TARGET/release/$BIN_NAME" >&2
    echo "  checked: $ROOT/target/release/$BIN_NAME" >&2
    echo "  pass [binary_path] or set TUNZIP_BIN after building with cargo" >&2
    exit 1
  fi
fi

[[ -f "$BIN_PATH" ]] || { echo "error: binary does not exist: $BIN_PATH" >&2; exit 1; }

for doc in README.md LICENSE-APACHE LICENSE-MIT; do
  [[ -s "$ROOT/$doc" ]] || { echo "error: required file missing at repo root: $doc" >&2; exit 1; }
done

mkdir -p "$DIST_DIR"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ARCHIVE_STEM="tunzip-${VERSION}-${TARGET}"
ARCHIVE_NAME="${ARCHIVE_STEM}.${ARCHIVE_EXT}"
STAGE="$WORK/$ARCHIVE_STEM"

mkdir -p "$STAGE"
cp "$BIN_PATH" "$STAGE/$BIN_NAME"
if [[ "$IS_WINDOWS" -eq 0 ]]; then
  chmod 0755 "$STAGE/$BIN_NAME"
fi
cp "$ROOT/README.md" "$ROOT/LICENSE-APACHE" "$ROOT/LICENSE-MIT" "$STAGE/"

OUT_PATH="$DIST_DIR/$ARCHIVE_NAME"
rm -f "$OUT_PATH"

if [[ "$IS_WINDOWS" -eq 1 ]]; then
  if command -v zip >/dev/null 2>&1; then
    (cd "$WORK" && zip -q -r "$OUT_PATH" "$ARCHIVE_STEM")
  elif command -v 7z >/dev/null 2>&1; then
    (cd "$WORK" && 7z a -tzip -bso0 -bsp0 "$OUT_PATH" "$ARCHIVE_STEM")
  elif command -v pwsh >/dev/null 2>&1; then
    pwsh -NoProfile -Command "Compress-Archive -Path '$STAGE' -DestinationPath '$OUT_PATH' -Force"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$WORK" "$ARCHIVE_STEM" "$OUT_PATH" <<'PY'
import os, sys, zipfile
work, stem, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
root = os.path.join(work, stem)
with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for base, _, files in os.walk(root):
        for name in sorted(files):
            full = os.path.join(base, name)
            arc = os.path.relpath(full, work)
            zf.write(full, arc)
PY
  else
    echo "error: no zip tool (zip, 7z, pwsh, or python3) found to create $ARCHIVE_NAME" >&2
    exit 1
  fi
else
  # COPYFILE_DISABLE=1 prevents macOS tar from embedding ._ AppleDouble metadata files.
  COPYFILE_DISABLE=1 tar -czf "$OUT_PATH" -C "$WORK" "$ARCHIVE_STEM"
fi

[[ -s "$OUT_PATH" ]] || { echo "error: archive was not created: $OUT_PATH" >&2; exit 1; }

echo "==> packaged $OUT_PATH"
write_checksums "$DIST_DIR"
