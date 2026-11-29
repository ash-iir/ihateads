#!/usr/bin/env bash
# Build script for the IHateAds Magisk / KernelSU / APatch ARM64 module ZIP
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="${SCRIPT_DIR}/module"
BINARY_SRC="${SCRIPT_DIR}/target/release/ihateadsd"
BINARY_DST="${MODULE_DIR}/bin/ihateadsd"

# Read version from module.prop (default v1.0.0)
VERSION="v1.0.0"
if [ -f "${MODULE_DIR}/module.prop" ]; then
    PROP_VER="$(sed -n 's/^version=//p' "${MODULE_DIR}/module.prop" | head -n 1 | tr -d '\r')"
    [ -n "$PROP_VER" ] && VERSION="$PROP_VER"
fi

OUT_ZIP="${SCRIPT_DIR}/ihateads-${VERSION}-arm64.zip"

if [ ! -f "$BINARY_SRC" ]; then
    echo "ERROR: Release binary not found at ${BINARY_SRC}" >&2
    echo "Run 'cargo build --release' first." >&2
    exit 1
fi

echo "==> Copying release binary to module/bin/ihateadsd"
mkdir -p "${MODULE_DIR}/bin"
cp -f "$BINARY_SRC" "$BINARY_DST"
chmod 0755 "$BINARY_DST"

echo "==> Ensuring script permissions (0755)"
for f in "${MODULE_DIR}"/*.sh "${MODULE_DIR}"/scripts/*.sh; do
    [ -f "$f" ] && chmod 0755 "$f"
done

echo "==> Packaging ${OUT_ZIP}"
rm -f "$OUT_ZIP"
(
    cd "$MODULE_DIR"
    zip -r -9 "$OUT_ZIP" . -x '*.DS_Store' -x '*.gitkeep'
)

echo "==> Built module package successfully:"
ls -lh "$OUT_ZIP"
