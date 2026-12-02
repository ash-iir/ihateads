#!/system/bin/sh
# IHateAds action: open the WebUI.
#  - KernelSU / KSU Next / SukiSU / APatch: open the manager's built-in WebUI directly.
#  - Magisk (or if that fails): open the default browser with the session token.

MODDIR="${0%/*}"
MODID="ihateads"
DATA_DIR="/data/adb/ihateads"
CONFIG_FILE="${DATA_DIR}/config.json"
PID_FILE="${DATA_DIR}/ihateadsd.pid"
API_PORT="15380"

if [ -f "$CONFIG_FILE" ]; then
    PORT_VAL="$(tr -d '\r\n' < "$CONFIG_FILE" | sed -n 's/.*"api_port"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
    [ -n "$PORT_VAL" ] && API_PORT="$PORT_VAL"
fi

daemon_running() {
    if [ -f "$PID_FILE" ]; then
        PID="$(cat "$PID_FILE" 2>/dev/null)"
        [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && return 0
    fi
    # PID file can be stale (e.g. after an in-app update); fall back to the process name.
    pidof ihateadsd >/dev/null 2>&1
}

if ! daemon_running && [ -f "$MODDIR/service.sh" ]; then
    echo "- ihateadsd is not running; starting it..."
    IHATEADS_IMMEDIATE=1 sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1 &
    # Wait until the daemon is up (max ~4s) instead of a fixed sleep.
    i=0
    while [ "$i" -lt 8 ]; do
        pidof ihateadsd >/dev/null 2>&1 && break
        sleep 0.5 2>/dev/null || sleep 1
        i=$((i + 1))
    done
fi

# Root managers export these when running module scripts.
open_manager_webui() {
    if [ -n "$APATCH" ]; then
        set -- "me.bmax.apatch/.ui.WebUIActivity"
    elif [ -n "$KSU" ]; then
        set -- \
            "me.weishu.kernelsu/.ui.webui.WebUIActivity" \
            "com.rifsxd.ksunext/.ui.webui.WebUIActivity" \
            "com.sukisu.ultra/.ui.webui.WebUIActivity"
    else
        return 1
    fi
    for comp in "$@"; do
        out="$(am start -n "$comp" -e id "$MODID" -e name "IHateAds" 2>&1)"
        case "$out" in
            *Error*|*error*|*Exception*|*"does not exist"*) continue ;;
        esac
        echo "- Opened IHateAds WebUI"
        return 0
    done
    return 1
}

open_manager_webui && exit 0

URL="http://127.0.0.1:${API_PORT}"
TOKEN="$(tr -dc '0-9a-fA-F' < "${DATA_DIR}/webui_token" 2>/dev/null)"
OPEN_URL="$URL"
[ "${#TOKEN}" -eq 32 ] && OPEN_URL="${URL}/?t=${TOKEN}"
echo "- Opening IHateAds WebUI in browser: ${URL}"
am start -a android.intent.action.VIEW -d "$OPEN_URL" >/dev/null 2>&1 || \
    echo "! Failed to launch browser automatically. Open ${URL} manually."
