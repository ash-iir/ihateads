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

# 4b. WebUI language (i18n): save the device locale as the WebUI default on first start.
#     Never overrides a language the user picked in WebUI Settings (see scripts/ui_lang.sh).
[ -f "$MODPATH/scripts/ui_lang.sh" ] && sh "$MODPATH/scripts/ui_lang.sh" "${DATA_DIR}" 2>/dev/null || true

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

# GET http://127.0.0.1:<api port><path> with the WebUI token (curl, else busybox wget).
iha_api_get() {
    _ag_tok="$(cat "${DATA_DIR}/webui_token" 2>/dev/null)"
    [ -n "$_ag_tok" ] || return 1
    _ag_port="$(sed -n 's/.*"api_port"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "${DATA_DIR}/config.json" 2>/dev/null | head -n 1)"
    [ -n "$_ag_port" ] || _ag_port=15380
    if command -v curl >/dev/null 2>&1; then
        curl -s -m 3 -H "X-WebUI-Token: ${_ag_tok}" "http://127.0.0.1:${_ag_port}$1" 2>/dev/null
    elif command -v busybox >/dev/null 2>&1; then
        busybox wget -q -T 3 -O - --header "X-WebUI-Token: ${_ag_tok}" "http://127.0.0.1:${_ag_port}$1" 2>/dev/null
    else
        return 1
    fi
}

# Number after "<key>": inside the "lists_update" object of /api/status (empty if absent).
lists_field() {
    printf '%s' "$1" | sed -n "s/.*\"lists_update\":{[^}]*\"$2\":\([a-z0-9]*\).*/\1/p" | head -n 1
}

wait_first_lists() {
    _wl_waited=0
    _wl_shown=""
    _wl_seen=0
    while [ "$_wl_waited" -lt 150 ]; do
        sleep 2
        _wl_waited=$((_wl_waited + 2))
        _wl_st="$(iha_api_get /api/status)" || continue
        case "$_wl_st" in *'"lists_update"'*) ;; *) continue ;; esac
        _wl_seen=1
        _wl_init="$(lists_field "$_wl_st" initial)"
        if [ "$_wl_init" = "false" ]; then
            _wl_rules="$(printf '%s' "$_wl_st" | sed -n 's/.*"total_rules":\([0-9]*\).*/\1/p' | head -n 1)"
            ui_print "- Filter lists ready (${_wl_rules:-?} DNS rules)"
            return 0
        fi
        _wl_done="$(lists_field "$_wl_st" done)"
        _wl_total="$(lists_field "$_wl_st" total)"
        if [ -n "$_wl_total" ] && [ "$_wl_total" != "0" ] && [ "${_wl_done}/${_wl_total}" != "$_wl_shown" ]; then
            _wl_shown="${_wl_done}/${_wl_total}"
            ui_print "- Downloading filter lists: ${_wl_shown}"
        fi
    done
    if [ "$_wl_seen" = "1" ]; then
        ui_print "- Filter lists are still downloading in the background"
    else
        ui_print "- IHateAds is still starting; filter lists download in the background"
    fi
    return 0
}

# 6. Zero-reboot live activation (when flashing inside booted Android, not recovery)
if [ "${BOOTMODE:-false}" = "true" ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    ui_print "- Zero-reboot mode: syncing module to ${LIVE_MOD}"

    # Sync $MODPATH (usually /data/adb/modules_update/ihateads) -> /data/adb/modules/ihateads
    # so KSU/APatch WebUI, action.sh, bin/ihateadsd, and scripts are live immediately.
    if [ "$MODPATH" != "$LIVE_MOD" ]; then
        mkdir -p "$LIVE_MOD"
        # Remove (not overwrite) every file a running shell may be reading: cp onto an
        # existing *.sh rewrites the same inode under a live mksh (finding 15).
        rm -rf "${LIVE_MOD}/bin" "${LIVE_MOD}/scripts" "${LIVE_MOD}/webroot"
        rm -f "${LIVE_MOD}"/*.sh
        cp -af "$MODPATH"/. "$LIVE_MOD"/ 2>/dev/null || cp -rf "$MODPATH"/* "$LIVE_MOD"/
        rm -f "${LIVE_MOD}/disable" "${LIVE_MOD}/remove"
        apply_module_perms "$LIVE_MOD"
    fi

    # Close all installer FDs ($OUTFD and 3..9) and spawn a single detached background activation
    # so KernelSU/Magisk flashing finishes in <1.5s with zero hang, clears the update-pending
    # marker, and starts ihateadsd + firewall rules cleanly.
    if [ -f "${LIVE_MOD}/service.sh" ]; then
        ui_print "- Activating IHateAds in background (no reboot required)..."
        (
            if [ -n "${OUTFD:-}" ]; then
                eval "exec ${OUTFD}>&-" 2>/dev/null || true
            fi
            for fd in 3 4 5 6 7 8 9; do
                eval "exec ${fd}>&-" 2>/dev/null || true
            done
            BG_CMD="sleep 1; rm -f '${LIVE_MOD}/update' '${LIVE_MOD}/remove' '${LIVE_MOD}/disable'; rm -rf '/data/adb/modules_update/${MODID}'; IHATEADS_IMMEDIATE=1 exec sh '${LIVE_MOD}/service.sh'"
            if command -v setsid >/dev/null 2>&1; then
                setsid sh -c "$BG_CMD" </dev/null >/dev/null 2>&1 &
            else
                nohup sh -c "$BG_CMD" </dev/null >/dev/null 2>&1 &
            fi
        )
    fi
    # 7. Wait (at most 150 s) until the daemon has downloaded the enabled filter lists, so the
    # module is ready with the latest lists when the install finishes. Progress goes to the
    # install log. Never fails or blocks the install for longer.
    wait_first_lists
else
    ui_print "- Recovery/offline install detected. IHateAds will start automatically on next boot."
fi

ui_print "- WebUI: KernelSU / APatch WebUI button, or on Magisk the Action button"
