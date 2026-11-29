#!/system/bin/sh
# IHateAds universal zero-reboot installer script (Magisk / KernelSU / APatch)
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

# 1. Verify ARM64 architecture
DETECTED_ARCH="${ARCH:-}"
if [ -z "$DETECTED_ARCH" ]; then
    ABI="$(getprop ro.product.cpu.abi 2>/dev/null || uname -m)"
    case "$ABI" in
        arm64-v8a|aarch64) DETECTED_ARCH="arm64" ;;
        *) DETECTED_ARCH="$ABI" ;;
    esac
fi

if [ "$DETECTED_ARCH" != "arm64" ]; then
    abort "Unsupported architecture: ${DETECTED_ARCH}. IHateAds requires arm64-v8a (aarch64)."
fi
ui_print "- Architecture verified: arm64-v8a"

# 2. Verify Android 10+ (API 29+)
DETECTED_API="${API:-$(getprop ro.build.version.sdk 2>/dev/null)}"
if [ -n "$DETECTED_API" ] && [ "$DETECTED_API" -lt 29 ] 2>/dev/null; then
    abort "Unsupported Android API level: ${DETECTED_API}. Android 10 (API 29) or higher is required."
fi
[ -n "$DETECTED_API" ] && ui_print "- Android API level: ${DETECTED_API}"

# 3. Ensure persistent data directory exists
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

# 4. Set permissions on staged $MODPATH
ui_print "- Setting executable permissions"
apply_module_perms "$MODPATH"

if [ ! -f "$MODPATH/bin/ihateadsd" ]; then
    ui_print "! Warning: bin/ihateadsd not found in module package"
fi

# 5. Zero-reboot live activation (when flashing inside booted Android, not recovery)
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
            # Close Magisk/KSU installer output FD if present so detached daemon cannot hold it open
            if [ -n "${OUTFD:-}" ]; then
                eval "exec ${OUTFD}>&-" 2>/dev/null || true
            fi
            IHATEADS_IMMEDIATE=1 sh "${LIVE_MOD}/service.sh" </dev/null >/dev/null 2>&1
        )
        if [ -f "${DATA_DIR}/ihateadsd.pid" ] && kill -0 "$(cat "${DATA_DIR}/ihateadsd.pid" 2>/dev/null)" 2>/dev/null; then
            ui_print "- IHateAds is LIVE now (PID $(cat "${DATA_DIR}/ihateadsd.pid")) — no reboot required!"
        else
            ui_print "! Warning: ihateadsd did not stay running; check ${DATA_DIR}/ihateadsd.log"
        fi
    fi
else
    ui_print "- Recovery/offline install detected. IHateAds will start automatically on next boot."
fi

ui_print "- WebUI: http://127.0.0.1:15380 (or KernelSU / APatch WebUI)"
