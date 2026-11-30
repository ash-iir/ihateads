#!/system/bin/sh
# IHateAds universal zero-reboot installer script (Magisk / KernelSU / APatch)
# Supports 4-ABI Universal ZIP (arm64-v8a, armeabi-v7a, x86_64, x86) & single-arch arm64 ZIP.
# Works immediately after flashing without requiring a reboot (no system/ overlay needed).

SKIPUNZIP=0

MODID="ihateads"
LIVE_MOD="/data/adb/modules/${MODID}"
DATA_DIR="/data/adb/ihateads"

# Fallback helpers when executed outside Magisk/KSU/APatch installer
if ! command -v ui_print >/dev/null 2>&1; then
    ui_print() { echo "$1"; }
fi
if ! command -v abort >/dev/null 2>&1; then
    abort() { echo "ERROR: $1" >&2; exit 1; }
fi

ui_print "****************************************"
ui_print "  IHateAds — Rust DNS + HTTPS AdBlocker "
ui_print "****************************************"

# 1. Detect device ABI (arm64-v8a, armeabi-v7a, x86_64, x86)
RAW_ARCH="${ARCH:-$(getprop ro.product.cpu.abi 2>/dev/null || uname -m)}"
case "$RAW_ARCH" in
    arm64|arm64-v8a|aarch64)
        ABI="arm64-v8a"
        ;;
    arm|armeabi-v7a|armv7l|armv7a)
        ABI="armeabi-v7a"
        ;;
    x64|x86_64)
        ABI="x86_64"
        ;;
    x86|i686|i386)
        ABI="x86"
        ;;
    *)
        abort "Unsupported architecture: ${RAW_ARCH}. Supported ABIs: arm64-v8a, armeabi-v7a, x86_64, x86."
        ;;
esac
ui_print "- Detected ABI: ${ABI}"

# 2. Verify Android 10+ (API 29+)
DETECTED_API="${API:-$(getprop ro.build.version.sdk 2>/dev/null)}"
if [ -n "$DETECTED_API" ] && [ "$DETECTED_API" -lt 29 ] 2>/dev/null; then
    abort "Unsupported Android API level: ${DETECTED_API}. Android 10 (API 29) or higher is required."
fi
[ -n "$DETECTED_API" ] && ui_print "- Android API level: ${DETECTED_API}"

# 3. Select matching ABI binary (universal 4-ABI layout or single-arch arm64 fallback)
if [ -f "$MODPATH/bin/$ABI/ihateadsd" ]; then
    ui_print "- Selecting ${ABI} binary and pruning unused ABIs"
    mv -f "$MODPATH/bin/$ABI/ihateadsd" "$MODPATH/bin/ihateadsd"
    rm -rf "$MODPATH/bin/arm64-v8a" "$MODPATH/bin/armeabi-v7a" "$MODPATH/bin/x86_64" "$MODPATH/bin/x86"
elif [ -f "$MODPATH/bin/ihateadsd" ]; then
    if [ "$ABI" != "arm64-v8a" ]; then
        abort "This single-arch package only contains arm64-v8a. Please flash ihateads-universal.zip for ${ABI}."
    fi
    ui_print "- Using bundled arm64-v8a binary"
else
    abort "Missing ihateadsd binary for ABI ${ABI} in module package."
fi

# 4. Ensure persistent data directory exists
ui_print "- Preparing data directory: ${DATA_DIR}"
mkdir -p "${DATA_DIR}/cacerts" "${DATA_DIR}/lists"
chmod 0755 "${DATA_DIR}" "${DATA_DIR}/cacerts" "${DATA_DIR}/lists"
chown -R 0:0 "${DATA_DIR}" 2>/dev/null || true

# Helper to apply permissions to a module directory
apply_module_perms() {
    target="$1"
    if command -v set_perm_recursive >/dev/null 2>&1; then
        set_perm_recursive "$target" 0 0 0755 0644
        [ -d "$target/bin" ] && set_perm_recursive "$target/bin" 0 0 0755 0755
        [ -d "$target/scripts" ] && set_perm_recursive "$target/scripts" 0 0 0755 0755
        for f in post-fs-data.sh service.sh action.sh uninstall.sh; do
            [ -f "$target/$f" ] && set_perm "$target/$f" 0 0 0755
        done
    else
        [ -f "$target/bin/ihateadsd" ] && chmod 0755 "$target/bin/ihateadsd"
        for f in "$target"/scripts/*.sh "$target"/post-fs-data.sh "$target"/service.sh "$target"/action.sh "$target"/uninstall.sh; do
            [ -f "$f" ] && chmod 0755 "$f"
        done
    fi
}

# 5. Set permissions on staged $MODPATH
ui_print "- Setting executable permissions"
apply_module_perms "$MODPATH"

# 6. Zero-reboot live activation (when flashing inside booted Android, not recovery)
if [ "${BOOTMODE:-false}" = "true" ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    ui_print "- Zero-reboot mode: syncing module to ${LIVE_MOD}"

    # Sync $MODPATH (usually /data/adb/modules_update/ihateads) -> /data/adb/modules/ihateads
    # so KSU/APatch WebUI, action.sh, bin/ihateadsd, and scripts are live immediately.
    if [ "$MODPATH" != "$LIVE_MOD" ]; then
        mkdir -p "$LIVE_MOD"
        rm -rf "${LIVE_MOD}/bin" "${LIVE_MOD}/scripts" "${LIVE_MOD}/webroot"
        cp -af "$MODPATH"/. "$LIVE_MOD"/ 2>/dev/null || cp -rf "$MODPATH"/* "$LIVE_MOD"/
        rm -f "${LIVE_MOD}/disable" "${LIVE_MOD}/remove"
        apply_module_perms "$LIVE_MOD"
    fi

    # Start ihateadsd detached (closing installer OUTFD & stdio so Magisk/KSU never hangs),
    # mount Root CA live into system/Conscrypt APEX, and apply iptables rules immediately.
    if [ -f "${LIVE_MOD}/service.sh" ]; then
        ui_print "- Starting ihateadsd daemon & applying firewall rules..."
        (
            if [ -n "${OUTFD:-}" ]; then
                eval "exec ${OUTFD}>&-" 2>/dev/null || true
            fi
            IHATEADS_IMMEDIATE=1 sh "${LIVE_MOD}/service.sh" </dev/null >/dev/null 2>&1
        )
        if [ -f "${DATA_DIR}/ihateadsd.pid" ] && kill -0 "$(cat "${DATA_DIR}/ihateadsd.pid" 2>/dev/null)" 2>/dev/null; then
            # Sync live-updated module.prop back to $MODPATH (modules_update)
            if [ "$MODPATH" != "$LIVE_MOD" ] && [ -f "${LIVE_MOD}/module.prop" ]; then
                cp -f "${LIVE_MOD}/module.prop" "${MODPATH}/module.prop" 2>/dev/null || true
            fi
            ui_print "- IHateAds is LIVE now (PID $(cat "${DATA_DIR}/ihateadsd.pid")) — no reboot required!"
        else
            ui_print "! Warning: ihateadsd did not stay running; check WebUI / module status."
        fi
    fi

    # Detached post-flash cleanup: clear KernelSU/Magisk 'update' marker and modules_update
    # right after the installer finishes its bookkeeping so the module card shows 100% active
    # with NO 'Update pending / Reboot' indicator.
    (
        if [ -n "${OUTFD:-}" ]; then
            eval "exec ${OUTFD}>&-" 2>/dev/null || true
        fi
        if command -v setsid >/dev/null 2>&1; then
            setsid sh -c "sleep 2; rm -f '${LIVE_MOD}/update' '${LIVE_MOD}/remove' '${LIVE_MOD}/disable'; rm -rf '/data/adb/modules_update/${MODID}'" </dev/null >/dev/null 2>&1 &
        else
            nohup sh -c "sleep 2; rm -f '${LIVE_MOD}/update' '${LIVE_MOD}/remove' '${LIVE_MOD}/disable'; rm -rf '/data/adb/modules_update/${MODID}'" </dev/null >/dev/null 2>&1 &
        fi
    )
else
    ui_print "- Recovery/offline install detected. IHateAds will start automatically on next boot."
fi

ui_print "- WebUI: http://127.0.0.1:15380 (or KernelSU / APatch WebUI)"
