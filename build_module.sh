#!/usr/bin/env bash
# Build script for the IHateAds Magisk / KernelSU / APatch ARM64 module ZIP
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="${SCRIPT_DIR}/module"
ROOT_PROP="${SCRIPT_DIR}/module.prop"
BINARY_SRC="${SCRIPT_DIR}/target/release/ihateadsd"
BINARY_DST="${MODULE_DIR}/bin/ihateadsd"

# Read version from module.prop (default v1.0.0)
VERSION="v1.0.0"
if [ -f "${ROOT_PROP}" ]; then
    PROP_VER="$(sed -n 's/^version=//p' "${ROOT_PROP}" | head -n 1 | tr -d '\r')"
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

# App icon helper (#25): optional for local builds. Without it the daemon falls back to
# scanning APK files for icons. CI builds it with javac + d8 (see .github/workflows/release.yml).
if [ -n "${ANDROID_JAR:-}" ] && [ -n "${D8:-}" ] && command -v javac >/dev/null 2>&1; then
    echo "==> Building bin/ihateads-icons.jar"
    ICON_TMP="$(mktemp -d)"
    javac -source 8 -target 8 -Xlint:-options -encoding UTF-8 -bootclasspath "$ANDROID_JAR" \
        -d "$ICON_TMP" $(find "${SCRIPT_DIR}/tools/iconhelper/src" -name '*.java')
    "$D8" --release --min-api 24 --lib "$ANDROID_JAR" --output "${MODULE_DIR}/bin/ihateads-icons.jar" \
        $(find "$ICON_TMP" -name '*.class')
    rm -rf "$ICON_TMP"
else
    echo "==> Skipping icon helper (set ANDROID_JAR=<sdk>/platforms/android-NN/android.jar and D8=<build-tools>/d8)"
fi

echo "==> Ensuring script permissions (0755)"
for f in "${MODULE_DIR}"/*.sh "${MODULE_DIR}"/scripts/*.sh; do
    [ -f "$f" ] && chmod 0755 "$f"
done

echo "==> Copying module.prop from repo root into module/"
cp -f "${ROOT_PROP}" "${MODULE_DIR}/module.prop"

echo "==> Packaging ${OUT_ZIP}"
rm -f "$OUT_ZIP"
(
    cd "$MODULE_DIR"
    zip -r -9 "$OUT_ZIP" . -x '*.DS_Store' -x '*.gitkeep'
)

echo "==> Built module package successfully:"
ls -lh "$OUT_ZIP"
