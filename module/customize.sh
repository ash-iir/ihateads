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

# --- Installer output -------------------------------------------------------------
# Short lines (the managers' terminals wrap at ~36 columns on a phone), one step per line,
# real values only (versions, device, sizes, time). Nothing here may slow the install.
iha_ms() {
    _t="$(date +%s%N 2>/dev/null)"
    case "$_t" in *N*|'') echo "$(( $(date +%s) * 1000 ))" ;; *) echo "$(( _t / 1000000 ))" ;; esac
}
T0="$(iha_ms)"
STEP=0
if [ "${BOOTMODE:-false}" = "true" ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    STEPS=5
else
    STEPS=3
fi
step() { STEP=$((STEP + 1)); ui_print " "; ui_print " [${STEP}/${STEPS}] $1"; }
ok() { ui_print "    ✓ $1"; }
info() { ui_print "    · $1"; }
warn() { ui_print "    ! $1"; }
prop_of() { sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1; }

NEW_VER="$(prop_of "$MODPATH/module.prop" version)"
OLD_VER="$(prop_of "$LIVE_MOD/module.prop" version)"
[ -f "$LIVE_MOD/remove" ] && OLD_VER=""
if [ "${KSU:-false}" = "true" ]; then
    MGR="KernelSU"
elif [ "${APATCH:-false}" = "true" ]; then
    MGR="APatch"
elif [ -n "${MAGISK_VER:-}" ]; then
    MGR="Magisk ${MAGISK_VER}"
else
    MGR="root"
fi

ui_print " "
ui_print " ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ui_print "   I H A T E A D S"
ui_print "   DNS + HTTPS ad blocker"
ui_print " ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ui_print "   ${NEW_VER:-IHateAds} · ${MGR}"
if [ -n "$OLD_VER" ] && [ "$OLD_VER" != "$NEW_VER" ]; then
    ui_print "   Update ${OLD_VER} → ${NEW_VER}"
elif [ -n "$OLD_VER" ]; then
    ui_print "   Reinstall ${NEW_VER}"
else
    ui_print "   Fresh install"
fi

step "Checking device"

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

# 2. Verify Android 10+ (API 29+)
DETECTED_API="${API:-$(getprop ro.build.version.sdk 2>/dev/null)}"
if [ -n "$DETECTED_API" ] && [ "$DETECTED_API" -lt 29 ] 2>/dev/null; then
    abort "Unsupported Android API level: ${DETECTED_API}. Android 10 (API 29) or higher is required."
fi
ANDROID_REL="$(getprop ro.build.version.release 2>/dev/null)"
ok "${ABI} · Android ${ANDROID_REL:-?}${DETECTED_API:+ (API ${DETECTED_API})}"

step "Installing engine"

# 3. Select matching ABI binary (universal 4-ABI layout or single-arch arm64 fallback)
if [ -f "$MODPATH/bin/$ABI/ihateadsd" ]; then
    mv -f "$MODPATH/bin/$ABI/ihateadsd" "$MODPATH/bin/ihateadsd"
    rm -rf "$MODPATH/bin/arm64-v8a" "$MODPATH/bin/armeabi-v7a" "$MODPATH/bin/x86_64" "$MODPATH/bin/x86"
elif [ -f "$MODPATH/bin/ihateadsd" ]; then
    if [ "$ABI" != "arm64-v8a" ]; then
        abort "This single-arch package only contains arm64-v8a. Please flash ihateads-universal.zip for ${ABI}."
    fi
else
    abort "Missing ihateadsd binary for ABI ${ABI} in module package."
fi

BIN_KB="$(( $(wc -c < "$MODPATH/bin/ihateadsd" 2>/dev/null || echo 0) / 1024 ))"
ok "ihateadsd for ${ABI} · $(( BIN_KB / 1024 )).$(( (BIN_KB % 1024) * 10 / 1024 )) MB"

# 4. Ensure persistent data directory exists
step "Your settings"
# Backups hold private keys: drop expired ones (older than 30 days) before one could be restored.
[ -f "$MODPATH/scripts/backup.sh" ] && sh "$MODPATH/scripts/backup.sh" prune >/dev/null 2>&1
if [ -s "${DATA_DIR}/config.json" ]; then
    ok "Kept as they are"
else
    LAST_BACKUP="$(ls -t /data/adb/ihateads-backup-*.tar.gz 2>/dev/null | head -n 1)"
    if [ -n "$LAST_BACKUP" ]; then
        ok "Backup found, restored on start"
        info "${LAST_BACKUP##*/}"
    else
        ok "Default settings"
    fi
fi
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
apply_module_perms "$MODPATH"

# Files a running install cannot do without (service start, supervisor, fail-open teardown).
LIVE_REQUIRED="service.sh module.prop scripts/supervise.sh scripts/iptables.sh bin/ihateadsd"

# live_swap: put the new files into the live module dir without ever leaving it incomplete.
# 1. Copy $MODPATH into a stage dir INSIDE the live dir (same filesystem, so the swap below is
#    a rename, also when /data/adb/modules is a loop-mounted image) and verify it.
# 2. Only then move each old top-level entry aside and the new one in (rename: a running shell
#    keeps reading its old, unlinked file; nothing is rewritten in place, finding 15).
# A failed copy or verify deletes the stage and leaves the old files untouched. Returns 1 then.
live_swap() {
    _stage="${LIVE_MOD}/.iha_stage"
    _old="${LIVE_MOD}/.iha_old"
    mkdir -p "$LIVE_MOD" || return 1
    rm -rf "$_stage" "$_old"
    mkdir -p "$_stage" "$_old" || { rm -rf "$_stage" "$_old"; return 1; }
    if ! cp -af "$MODPATH"/. "$_stage"/ 2>/dev/null; then
        rm -rf "${_stage:?}"/* "${_stage:?}"/.[!.]* 2>/dev/null
        cp -Rf "$MODPATH"/. "$_stage"/ 2>/dev/null || { rm -rf "$_stage" "$_old"; return 1; }
    fi
    rm -f "$_stage/customize.sh" "$_stage/disable" "$_stage/remove" "$_stage/update"
    # Verify: every required file non-empty and identical, and as many files as the source.
    for _f in $LIVE_REQUIRED; do
        [ -s "$_stage/$_f" ] || { rm -rf "$_stage" "$_old"; return 1; }
        if command -v cmp >/dev/null 2>&1; then
            cmp -s "$MODPATH/$_f" "$_stage/$_f" || { rm -rf "$_stage" "$_old"; return 1; }
        fi
    done
    _n_src="$(find "$MODPATH" -type f ! -name customize.sh ! -name disable ! -name remove ! -name update 2>/dev/null | wc -l | tr -d ' ')"
    _n_stg="$(find "$_stage" -type f 2>/dev/null | wc -l | tr -d ' ')"
    [ -n "$_n_src" ] && [ "$_n_src" = "$_n_stg" ] || { rm -rf "$_stage" "$_old"; return 1; }
    apply_module_perms "$_stage"
    # Swap, entry by entry. If a rename fails, every entry swapped so far goes back, so the
    # live dir is either all old or all new.
    _swapped=""
    for _e in "$_stage"/* "$_stage"/.[!.]*; do
        [ -e "$_e" ] || continue
        _b="${_e##*/}"
        if [ -e "${LIVE_MOD}/$_b" ]; then
            mv -f "${LIVE_MOD}/$_b" "$_old/$_b" || { live_swap_back "$_swapped"; return 1; }
        fi
        if ! mv -f "$_e" "${LIVE_MOD}/$_b"; then
            [ -e "$_old/$_b" ] && mv -f "$_old/$_b" "${LIVE_MOD}/$_b"
            live_swap_back "$_swapped"
            return 1
        fi
        _swapped="$_swapped $_b"
    done
    # Top-level scripts the new version no longer ships (the old installer removed every *.sh).
    for _e in "${LIVE_MOD}"/*.sh; do
        [ -f "$_e" ] || continue
        [ -e "$MODPATH/${_e##*/}" ] || mv -f "$_e" "$_old/" 2>/dev/null
    done
    rm -f "${LIVE_MOD}/disable" "${LIVE_MOD}/remove" "${LIVE_MOD}/customize.sh"
    rm -rf "$_stage"
    # Keep the previous version (same filesystem, a rename) for one automatic rollback when the
    # new daemon cannot start (service.sh); service.sh deletes it once the new daemon is up.
    rm -rf "${LIVE_MOD}/.iha_prev"
    if [ -s "$_old/bin/ihateadsd" ] && [ -s "$_old/service.sh" ] && [ -s "$_old/module.prop" ] \
        && mv -f "$_old" "${LIVE_MOD}/.iha_prev" 2>/dev/null; then
        touch "${DATA_DIR:-/data/adb/ihateads}/post_update" 2>/dev/null
    else
        rm -f "${DATA_DIR:-/data/adb/ihateads}/post_update" 2>/dev/null
    fi
    rm -rf "$_old"
    return 0
}

# live_swap_back "<entries>": undo a partial swap (new entries out, old ones back in).
live_swap_back() {
    for _b in $1; do
        rm -rf "${LIVE_MOD:?}/$_b"
        [ -e "${LIVE_MOD}/.iha_old/$_b" ] && mv -f "${LIVE_MOD}/.iha_old/$_b" "${LIVE_MOD}/$_b"
    done
    rm -rf "${LIVE_MOD}/.iha_stage" "${LIVE_MOD}/.iha_old"
}

# 6. Zero-reboot live activation (when flashing inside booted Android, not recovery)
if [ "${BOOTMODE:-false}" = "true" ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    step "Going live, no reboot"

    # Sync $MODPATH (usually /data/adb/modules_update/ihateads) -> /data/adb/modules/ihateads
    # so KSU/APatch WebUI, action.sh, bin/ihateadsd, and scripts are live immediately.
    LIVE_OK=1
    if [ "$MODPATH" != "$LIVE_MOD" ]; then
        live_swap || LIVE_OK=0
    fi

    # Only go live (and later delete the staged copy) when the live copy is complete.
    # A failed/partial copy (e.g. /data full) keeps modules_update + the manager's update
    # marker, so the normal reboot path still installs the module instead of a broken one;
    # the running install keeps its old, complete files (its fail-open scripts included).
    for f in $LIVE_REQUIRED; do
        [ -s "${LIVE_MOD}/$f" ] || LIVE_OK=0
    done
    if [ "$MODPATH" != "$LIVE_MOD" ] && [ "$LIVE_OK" = "1" ] && command -v cmp >/dev/null 2>&1; then
        cmp -s "$MODPATH/bin/ihateadsd" "${LIVE_MOD}/bin/ihateadsd" || LIVE_OK=0
    fi
    if [ "$LIVE_OK" != "1" ]; then
        warn "Could not copy the module live"
        warn "Reboot to finish the install"
    else
        ok "Module is live"
    fi

    # Close all installer FDs ($OUTFD and 3..9) and spawn a single detached background activation
    # so KernelSU/Magisk flashing finishes in <1.5s with zero hang, clears the update-pending
    # marker, and starts ihateadsd + firewall rules cleanly.
    # The manager is not done when customize.sh returns: Magisk/KernelSU/APatch's installer
    # then touches modules/<id>/update, and ksud/apd copy modules_update/<id>/module.prop
    # (a hard error, "Flash failed, error code 1", if that dir is already gone). So the
    # background job first waits (bounded) for the installer shell ($$) and, for ksud/apd,
    # for the manager process itself to exit, and only then removes the staged dir and the
    # update marker (in that order). A fixed "sleep 1" raced both steps.
    INST_PID="$$"
    INST_PPID=""
    case "$(cat "/proc/${PPID}/cmdline" 2>/dev/null)" in
        *ksud*|*apd*) INST_PPID="$PPID" ;;
    esac
    if [ "$LIVE_OK" = "1" ] && [ -f "${LIVE_MOD}/service.sh" ]; then
        (
            if [ -n "${OUTFD:-}" ]; then
                eval "exec ${OUTFD}>&-" 2>/dev/null || true
            fi
            for fd in 3 4 5 6 7 8 9; do
                eval "exec ${fd}>&-" 2>/dev/null || true
            done
            BG_CMD="i=0; while [ \$i -lt 60 ] && kill -0 ${INST_PID} 2>/dev/null; do sleep 0.5 2>/dev/null || sleep 1; i=\$((i+1)); done; \
if [ -n '${INST_PPID}' ]; then i=0; while [ \$i -lt 60 ] && kill -0 '${INST_PPID}' 2>/dev/null; do sleep 0.5 2>/dev/null || sleep 1; i=\$((i+1)); done; fi; \
sleep 1; rm -rf '/data/adb/modules_update/${MODID}'; rm -f '${LIVE_MOD}/update' '${LIVE_MOD}/remove' '${LIVE_MOD}/disable'; \
if [ -f '${LIVE_MOD}/scripts/open_webui.sh' ]; then sh '${LIVE_MOD}/scripts/open_webui.sh' </dev/null >/dev/null 2>&1 & fi; \
IHATEADS_IMMEDIATE=1 exec sh '${LIVE_MOD}/service.sh'"
            if command -v setsid >/dev/null 2>&1; then
                setsid sh -c "$BG_CMD" </dev/null >/dev/null 2>&1 &
            else
                nohup sh -c "$BG_CMD" </dev/null >/dev/null 2>&1 &
            fi
        )
    fi
    step "Starting protection"
    if [ "$LIVE_OK" = "1" ]; then
        ok "Starting in the background"
        if [ -n "$OLD_VER" ] && [ -s "${DATA_DIR}/config.json" ]; then
            info "Your filter lists stay loaded"
        else
            info "Filter lists download next"
            info "WebUI shows the live progress"
        fi
    else
        info "Starts after the reboot"
    fi
else
    ui_print " "
    info "Offline install (recovery)"
    info "Starts on the next boot"
fi

T1="$(iha_ms)"
DT=$(( T1 - T0 ))
ui_print " "
ui_print " ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ui_print "   ✓ Done in $(( DT / 1000 )).$(( (DT % 1000) / 100 )) s"
if [ "${LIVE_OK:-0}" = "1" ]; then
    ui_print "   No reboot needed"
    case "$MGR" in
        Magisk*|root) ui_print "   Open: Modules › IHateAds › Action" ;;
        *) ui_print "   The WebUI opens by itself" ;;
    esac
else
    case "$MGR" in
        Magisk*|root) ui_print "   Open: Modules › IHateAds › Action" ;;
        *) ui_print "   Open: Modules › IHateAds › WebUI" ;;
    esac
fi
ui_print " ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
true
