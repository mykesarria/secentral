#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=$(tr -d '[:space:]' < "$ROOT/VERSION")
OUTPUT=${1:-"$ROOT/dist/secentral-${VERSION}-evidence.tar.xz"}
OUTPUT=$(realpath -m "$OUTPUT")
OUTPUT_DIR=$(dirname -- "$OUTPUT")
PACKAGE_ROOT="secentral-${VERSION}-evidence"

mkdir -p "$OUTPUT_DIR"
STAGE=$(mktemp -d)
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT
mkdir -p "$STAGE/$PACKAGE_ROOT/docs"

for directory in reports archive; do
  if [[ -d "$ROOT/docs/$directory" ]]; then
    cp -a "$ROOT/docs/$directory" "$STAGE/$PACKAGE_ROOT/docs/"
  fi
done

cat > "$STAGE/$PACKAGE_ROOT/README.md" <<EOT
# SECENTRAL ${VERSION} — evidências e arquivo histórico

Este pacote contém relatórios, resultados históricos e código arquivado que não
participam do build. A fonte executável é distribuída separadamente pelo alvo
\`make package-source\`.
EOT

rm -f "$OUTPUT" "$OUTPUT.sha256"
tar \
  --sort=name \
  --mtime='UTC 1970-01-01' \
  --owner=0 --group=0 --numeric-owner \
  -C "$STAGE" \
  -cJf "$OUTPUT" \
  "$PACKAGE_ROOT"
(
  cd "$OUTPUT_DIR"
  sha256sum "$(basename -- "$OUTPUT")" > "$(basename -- "$OUTPUT").sha256"
)
printf 'Evidence package: %s\n' "$OUTPUT"
printf 'SHA-256 file: %s.sha256\n' "$OUTPUT"
printf 'Compressed size: %s\n' "$(du -h "$OUTPUT" | cut -f1)"
