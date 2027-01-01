#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=$(tr -d '[:space:]' < "$ROOT/VERSION")
OUTPUT=${1:-"$ROOT/dist/secentral-${VERSION}-source-built.tar.xz"}
OUTPUT=$(realpath -m "$OUTPUT")
OUTPUT_DIR=$(dirname -- "$OUTPUT")
PACKAGE_ROOT="secentral-${VERSION}-source"

mkdir -p "$OUTPUT_DIR"
STAGE=$(mktemp -d)
cleanup() {
  rm -rf "$STAGE"
}
trap cleanup EXIT

# A binary built without -trimpath carries the builder's home directory.
for binary in "$ROOT"/dist/secentral-manager "$ROOT"/dist/secentral-netdaemon; do
  if [[ -f "$binary" ]] && LC_ALL=C grep -aqE '/(home|root|Users)/[^/]+/go/|/root/go/' "$binary"; then
    echo "$(basename -- "$binary") contains paths of the build machine; rebuild it with make build" >&2
    exit 1
  fi
done

mkdir -p "$STAGE/$PACKAGE_ROOT"
# Copy only deliverable content into the staging tree. Excluding dependency
# caches before copying avoids spending minutes duplicating node_modules/vendor
# just to delete them again on development machines.
rsync -a \
  --exclude '/.git/' \
  --exclude '/.agents/' \
  --exclude '/.codex/' \
  --exclude '/docs/debug/' \
  --exclude '/.private-terms' \
  --exclude '/netdaemon' \
  --exclude '/node_modules/' \
  --exclude '/webui/node_modules/' \
  --exclude '/vendor/' \
  --exclude '/webui/.vite/' \
  --exclude '/playwright-report/' \
  --exclude '/test-results/' \
  --exclude '/cmd/manager/web/app/vendor.nobody-backup/' \
  "$ROOT/" "$STAGE/$PACKAGE_ROOT/"

# Delivery contains the useful source tree plus already-produced runtime assets
# and binaries. Dependency caches, VCS metadata, test evidence and local-agent
# state are intentionally excluded so extraction is small and writable.

# Visual design/evidence exports are not required to build or run SECENTRAL.
rm -f \
  "$STAGE/$PACKAGE_ROOT/SECENTRAL — Sistema visual operacional.pdf" \
  "$STAGE/$PACKAGE_ROOT/secentral-identidade-visual-fluent-design.html"

# Never recursively embed earlier deliveries or transient language caches.
find "$STAGE/$PACKAGE_ROOT" -maxdepth 1 -type f \
  \( -name 'secentral-*.tar.xz' -o -name 'secentral-*.tar.xz.sha256' \) -delete
find "$STAGE/$PACKAGE_ROOT" -type d \
  \( -name __pycache__ -o -name '.pytest_cache' -o -name '.cache' \) \
  -prune -exec rm -rf {} +
find "$STAGE/$PACKAGE_ROOT" -type f \
  \( -name '*.pyc' -o -name '*.pyo' -o -name '*.log' \) -delete

# Keep the delivery writable after normal extraction even if the archive was
# produced from a root-owned CI/work directory. Executable entrypoints and the
# prebuilt binaries retain execute permission.
find "$STAGE/$PACKAGE_ROOT" -type d -exec chmod 0755 {} + -exec chmod g-s {} +
find "$STAGE/$PACKAGE_ROOT" -type f -exec chmod 0644 {} +
find "$STAGE/$PACKAGE_ROOT/installer" "$STAGE/$PACKAGE_ROOT/scripts" \
  -type f -name '*.sh' -exec chmod 0755 {} +
find "$STAGE/$PACKAGE_ROOT/scripts" -type f -name '*.py' -exec chmod 0755 {} +
if [[ -d "$STAGE/$PACKAGE_ROOT/dist" ]]; then
  find "$STAGE/$PACKAGE_ROOT/dist" -maxdepth 1 -type f \
    \( -name 'secentral-manager' -o -name 'secentral-netdaemon' \) \
    -exec chmod 0755 {} +
fi

rm -f "$OUTPUT" "$OUTPUT.sha256"
tar \
  --sort=name \
  --mtime='UTC 1970-01-01' \
  --owner=1000 --group=1000 --numeric-owner \
  -C "$STAGE" \
  -cJf "$OUTPUT" \
  "$PACKAGE_ROOT"

(
  cd "$OUTPUT_DIR"
  sha256sum "$(basename -- "$OUTPUT")" > "$(basename -- "$OUTPUT").sha256"
)

printf 'Source + built package: %s\n' "$OUTPUT"
printf 'SHA-256 file: %s.sha256\n' "$OUTPUT"
printf 'Compressed size: %s\n' "$(du -h "$OUTPUT" | cut -f1)"
