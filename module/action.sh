#!/system/bin/sh
# IHateAds action script: open WebUI in default Android browser (Magisk / KSU / APatch)

MODDIR="${0%/*}"
DATA_DIR="/data/adb/ihateads"
CONFIG_FILE="${DATA_DIR}/config.json"
PID_FILE="${DATA_DIR}/ihateadsd.pid"
API_PORT="15380"

# Read custom api_port from config.json if configured
if [ -f "$CONFIG_FILE" ]; then
    PORT_VAL="$(tr -d '\r\n' < "$CONFIG_FILE" | sed -n 's/.*"api_port"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
    [ -n "$PORT_VAL" ] && API_PORT="$PORT_VAL"
fi

# Ensure daemon is running before opening WebUI
DAEMON_RUNNING=0
if [ -f "$PID_FILE" ]; then
    PID="$(cat "$PID_FILE" 2>/dev/null)"
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
        DAEMON_RUNNING=1
    fi
fi

if [ "$DAEMON_RUNNING" -eq 0 ] && [ -f "$MODDIR/service.sh" ]; then
    echo "- ihateadsd is not running; starting service..."
    IHATEADS_IMMEDIATE=1 sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1 &
    sleep 2
fi

URL="http://127.0.0.1:${API_PORT}"
# Pass the WebUI token in the URL so the browser (an ordinary app UID) is authorised;
# the daemon no longer hands the token to arbitrary local apps.
TOKEN="$(tr -dc '0-9a-fA-F' < "${DATA_DIR}/webui_token" 2>/dev/null)"
OPEN_URL="$URL"
[ "${#TOKEN}" -eq 32 ] && OPEN_URL="${URL}/?t=${TOKEN}"
echo "- Opening IHateAds WebUI: ${URL}"
am start -a android.intent.action.VIEW -d "$OPEN_URL" >/dev/null 2>&1 || \
    echo "! Failed to launch browser automatically. Open ${URL} manually."
