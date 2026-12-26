#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds Action button: refresh all enabled filter lists now.
# KernelSU / APatch: open the WebUI from the manager's WebUI button.
# Magisk has no WebUI host, so on Magisk this button also opens the WebUI in the
# browser with the access token (the only way to unlock it there).

MODDIR="${0%/*}"
DATA_DIR="/data/adb/ihateads"
PID_FILE="${DATA_DIR}/ihateadsd.pid"
RUN_PID_FILE="/dev/.ihateads_daemon.pid"
DAEMON="${MODDIR}/bin/ihateadsd"
T0="$(date +%s 2>/dev/null)"
step() { echo "- [+$(( $(date +%s 2>/dev/null) - T0 ))s] $*"; }

# True if /proc/<pid>/cmdline contains <text> (`cat` in a command substitution, never `tr`
# reading the file: toybox tr spins on a pid that exits meanwhile).
pid_cmdline_has() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    _pch_c="$(cat "/proc/$1/cmdline" 2>/dev/null)"
    case "$_pch_c" in *"$2"*) return 0 ;; esac
    return 1
}

daemon_running() {
    for _pf in "$RUN_PID_FILE" "$PID_FILE"; do
        [ -f "$_pf" ] || continue
        PID="$(cat "$_pf" 2>/dev/null)"
        # A reused pid of another process does not count.
        [ -n "$PID" ] && pid_cmdline_has "$PID" ihateadsd && return 0
    done
    # PID file can be stale (e.g. after an in-app update); fall back to the process name.
    pidof ihateadsd >/dev/null 2>&1
}

echo "IHateAds: updating filter lists"
echo ""

if ! daemon_running; then
    if [ ! -f "$MODDIR/service.sh" ]; then
        echo "! Daemon is not running and service.sh is missing."
        exit 1
    fi
    step "Daemon is not running, starting it..."
    # Own session: a manager that tears down the Action's process group when this script
    # ends must not kill service.sh halfway (before it starts the supervisor).
    if command -v setsid >/dev/null 2>&1; then
        IHATEADS_IMMEDIATE=1 setsid sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1 &
    else
        IHATEADS_IMMEDIATE=1 sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1 &
    fi
    i=0
    while [ "$i" -lt 20 ]; do
        pidof ihateadsd >/dev/null 2>&1 && break
        sleep 0.5 2>/dev/null || sleep 1
        i=$((i + 1))
    done
    # Give the API a moment to start listening
    sleep 2
fi

if [ ! -x "$DAEMON" ]; then
    chmod 0755 "$DAEMON" 2>/dev/null
fi

# The manager that runs this script says who it is in the environment (KernelSU: KSU=true,
# APatch: APATCH=true, Magisk: MAGISK_VER). Folders are only a fallback when none is set:
# /data/adb/ksu or /data/adb/ap are often left behind after switching managers.
is_magisk() {
    [ "${KSU:-}" = "true" ] && return 1
    [ "${APATCH:-}" = "true" ] && return 1
    [ -n "${MAGISK_VER:-}" ] && return 0
    command -v magisk >/dev/null 2>&1 && magisk -v >/dev/null 2>&1 && return 0
    [ -d /data/adb/ksu ] && return 1
    [ -d /data/adb/ap ] && return 1
    [ -d /data/adb/magisk ]
}

# Top-level "api_port" from config.json, read with iptables.sh's depth-aware reader (a nested
# key of the same name never counts); 15380 when missing or not in 1-65535.
api_port() {
    _ap=""
    if [ -f "${DATA_DIR}/config.json" ] && [ -f "$MODDIR/scripts/iptables.sh" ]; then
        _ap="$(IHATEADS_IPT_LIB=1 IHATEADS_DATA_DIR="$DATA_DIR" sh -c '. "$1"; json_get_top_scalar api_port' \
            _ "$MODDIR/scripts/iptables.sh" </dev/null 2>/dev/null)"
    fi
    case "$_ap" in ''|*[!0-9]*) echo 15380; return 0 ;; esac
    _ap="${_ap#"${_ap%%[!0]*}"}"
    if [ -z "$_ap" ] || [ "${#_ap}" -gt 5 ] || [ "$_ap" -gt 65535 ]; then
        echo 15380
    else
        echo "$_ap"
    fi
}

open_webui_magisk() {
    TOKEN_FILE="${DATA_DIR}/webui_token"
    # Fresh token for every browser launch (review api #9): the old one may sit in the
    # browser history from an earlier ?t= URL. The daemon re-reads the file on change.
    NEW_TOKEN="$(head -c 16 /dev/urandom 2>/dev/null | od -An -tx1 2>/dev/null | tr -dc '0-9a-f')"
    if [ "${#NEW_TOKEN}" -eq 32 ]; then
        ( umask 077; printf '%s\n' "$NEW_TOKEN" > "${TOKEN_FILE}.new" ) \
            && chmod 0600 "${TOKEN_FILE}.new" && mv -f "${TOKEN_FILE}.new" "$TOKEN_FILE"
    fi
    i=0
    while [ ! -s "$TOKEN_FILE" ] && [ "$i" -lt 10 ]; do
        sleep 1
        i=$((i + 1))
    done
    TOKEN="$(cat "$TOKEN_FILE" 2>/dev/null | tr -dc '0-9a-fA-F')"
    PORT="$(api_port)"
    if [ -z "$TOKEN" ]; then
        step "Could not read the WebUI token; open http://127.0.0.1:${PORT} after the daemon starts."
        return 1
    fi
    # The WebUI port only answers the root manager and apps given a short grant (issue #28),
    # so the browser that opens the page gets one (30 min; press Action again for more).
    BEFORE_PKG="$(foreground_pkg)"
    BROWSER_PKG="$(default_browser_pkg)"
    [ -n "$BROWSER_PKG" ] && grant_api "$BROWSER_PKG"
    # The WebUI port only opens while the WebUI is used (issue #28): open it for the browser.
    "$DAEMON" --wake-api </dev/null >/dev/null 2>&1 || true
    step "Opening the WebUI in your browser..."
    am start -a android.intent.action.VIEW -d "http://127.0.0.1:${PORT}/?t=${TOKEN}" >/dev/null 2>&1 \
        || step "Could not open a browser. Open http://127.0.0.1:${PORT} manually."
    if [ -z "$BROWSER_PKG" ]; then
        # No default browser: the user picks one in the chooser. Grant the app that comes up
        # (it may need one reload of the page).
        i=0
        while [ "$i" -lt 40 ]; do
            sleep 0.5 2>/dev/null || sleep 1
            P="$(foreground_pkg)"
            case "$P" in
                ''|android|com.android.systemui|"$BEFORE_PKG") ;;
                *) grant_api "$P"; break ;;
            esac
            i=$((i + 1))
        done
    fi
}

IPT_SH="${MODDIR}/scripts/iptables.sh"
grant_api() {
    [ -f "$IPT_SH" ] && sh "$IPT_SH" grant-package "$1" 1800 </dev/null >/dev/null 2>&1
}

foreground_pkg() {
    _top="$(dumpsys activity activities 2>/dev/null | awk '/^Display #/ { d = $2 } /topResumedActivity|mResumedActivity/ { if (d == "#0") { print; f = 1; exit } if (a == "") a = $0 } END { if (!f && a != "") print a }')"
    _p="$(printf '%s' "$_top" | grep -o '[A-Za-z][A-Za-z0-9_.]*/[A-Za-z0-9_.$]*' | head -n 1)"
    echo "${_p%%/*}"
}

# Package that opens http links without asking (empty when Android would show a chooser).
default_browser_pkg() {
    _a="$(cmd package resolve-activity --brief -a android.intent.action.VIEW -d "http://127.0.0.1:${PORT}/" 2>/dev/null | tail -n 1)"
    case "$_a" in
        */*) ;;
        *) return 0 ;;
    esac
    _p="${_a%%/*}"
    case "$_p" in
        ''|android|*' '*|*=*) return 0 ;;
    esac
    case "$_a" in *ResolverActivity*|*ChooserActivity*) return 0 ;; esac
    echo "$_p"
}

step "Downloading lists (this can take up to a minute)..."
"$DAEMON" --update-lists
RC=$?
echo ""
if [ "$RC" -eq 0 ]; then
    step "Done. New rules are active, no reboot needed."
else
    step "Update failed. Check your internet connection and try again."
fi
if is_magisk; then
    echo ""
    open_webui_magisk
fi
exit "$RC"
