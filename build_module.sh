#!/usr/bin/env bash
# Local test build of the IHateAds module ZIP, packaged the same way as the release workflow
# (.github/workflows/release.yml): per-ABI bin/<abi>/ihateadsd layout, stripped binaries,
# module/module.prop as is. Built in a temporary stage directory; no tracked file is changed.
# Releases are built by the workflow only (signed SHA256SUMS); this zip is unsigned.
#
# Build the binaries first, e.g. cargo build --release --target aarch64-linux-android
# (any of aarch64-linux-android, armv7-linux-androideabi, x86_64-linux-android,
# i686-linux-android; a plain target/release/ihateadsd is packaged as arm64-v8a).
# Optional: STRIP=<ndk>/toolchains/llvm/prebuilt/<host>/bin/llvm-strip (or ANDROID_NDK_HOME),
# ANDROID_JAR=<sdk>/platforms/android-NN/android.jar and D8=<build-tools>/d8 for the icon helper.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="${SCRIPT_DIR}/module"

VERSION="$(sed -n 's/^version=//p' "${MODULE_DIR}/module.prop" | head -n 1 | tr -d '\r')"
[ -n "$VERSION" ] || { echo "ERROR: no version= in module/module.prop" >&2; exit 1; }
OUT_ZIP="${SCRIPT_DIR}/ihateads-${VERSION}-local.zip"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp -a "${MODULE_DIR}/." "${STAGE}/"
rm -rf "${STAGE:?}/bin"

# WebUI: minified like the release build when the minifier is installed
# (npm ci --prefix .github/scripts/webui-minify --ignore-scripts); the sources stay as they are.
MINIFY_DIR="${SCRIPT_DIR}/.github/scripts/webui-minify"
if command -v node >/dev/null 2>&1 && [ -d "${MINIFY_DIR}/node_modules/esbuild" ]; then
    echo "==> Minifying WebUI"
    node "${MINIFY_DIR}/minify.js" "${STAGE}/webroot"
else
    echo "WARNING: WebUI not minified (npm ci --prefix .github/scripts/webui-minify --ignore-scripts)" >&2
fi

STRIP="${STRIP:-}"
if [ -z "$STRIP" ] && [ -n "${ANDROID_NDK_HOME:-}" ]; then
    STRIP="$(find "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt" -path "*/bin/llvm-strip" 2>/dev/null | head -n 1 || true)"
fi
[ -n "$STRIP" ] || STRIP="$(command -v llvm-strip || true)"

found=0
for pair in aarch64-linux-android:arm64-v8a armv7-linux-androideabi:armeabi-v7a \
    x86_64-linux-android:x86_64 i686-linux-android:x86; do
    target="${pair%%:*}"
    abi="${pair#*:}"
    src="${SCRIPT_DIR}/target/${target}/release/ihateadsd"
    [ -f "$src" ] || continue
    mkdir -p "${STAGE}/bin/${abi}"
    cp -f "$src" "${STAGE}/bin/${abi}/ihateadsd"
    found=$((found + 1))
done
if [ "$found" -eq 0 ] && [ -f "${SCRIPT_DIR}/target/release/ihateadsd" ]; then
    mkdir -p "${STAGE}/bin/arm64-v8a"
    cp -f "${SCRIPT_DIR}/target/release/ihateadsd" "${STAGE}/bin/arm64-v8a/ihateadsd"
    found=1
fi
if [ "$found" -eq 0 ]; then
    echo "ERROR: no ihateadsd binary under target/<android target>/release/ (cargo build --release --target ...)" >&2
    exit 1
fi
for bin in "${STAGE}"/bin/*/ihateadsd; do
    if [ -n "$STRIP" ] && [ -x "$STRIP" ]; then
        "$STRIP" --strip-all "$bin"
    else
        echo "WARNING: llvm-strip not found; ${bin#"${STAGE}"/} is not stripped" >&2
    fi
    chmod 0755 "$bin"
    echo "==> ${bin#"${STAGE}"/}: $(wc -c < "$bin") bytes"
done

# App icon helper (#25): optional locally. Without it the daemon falls back to scanning APK
# files for icons.
if [ -n "${ANDROID_JAR:-}" ] && [ -n "${D8:-}" ] && command -v javac >/dev/null 2>&1; then
    echo "==> Building bin/ihateads-icons.jar"
    mkdir -p "${STAGE}/.icon_classes"
    # shellcheck disable=SC2046
    javac -source 8 -target 8 -Xlint:-options -encoding UTF-8 -bootclasspath "$ANDROID_JAR" \
        -d "${STAGE}/.icon_classes" $(find "${SCRIPT_DIR}/iconhelper/src" -name '*.java')
    # shellcheck disable=SC2046
    "$D8" --release --min-api 24 --lib "$ANDROID_JAR" --output "${STAGE}/bin/ihateads-icons.jar" \
        $(find "${STAGE}/.icon_classes" -name '*.class')
    rm -rf "${STAGE}/.icon_classes"
    chmod 0644 "${STAGE}/bin/ihateads-icons.jar"
else
    echo "==> Skipping icon helper (set ANDROID_JAR=<sdk>/platforms/android-NN/android.jar and D8=<build-tools>/d8)"
fi

chmod 0755 "${STAGE}"/*.sh "${STAGE}"/scripts/*.sh

echo "==> Packaging ${OUT_ZIP}"
rm -f "$OUT_ZIP"
(
    cd "$STAGE"
    zip -r -9 "$OUT_ZIP" . -x '*.DS_Store' -x '*.gitkeep'
)
echo "==> Built (unsigned, local test only):"
ls -lh "$OUT_ZIP"
