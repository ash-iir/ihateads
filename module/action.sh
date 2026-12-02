#!/system/bin/sh
# IHateAds Action button: refresh all enabled filter lists now.
# (Open the WebUI from your root manager's WebUI button.)

MODDIR="${0%/*}"
DATA_DIR="/data/adb/ihateads"
PID_FILE="${DATA_DIR}/ihateadsd.pid"
DAEMON="${MODDIR}/bin/ihateadsd"
T0="$(date +%s 2>/dev/null)"
step() { echo "- [+$(( $(date +%s 2>/dev/null) - T0 ))s] $*"; }

daemon_running() {
    if [ -f "$PID_FILE" ]; then
        PID="$(cat "$PID_FILE" 2>/dev/null)"
        [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && return 0
    fi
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
    IHATEADS_IMMEDIATE=1 sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1 &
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

step "Downloading lists (this can take up to a minute)..."
"$DAEMON" --update-lists
RC=$?
echo ""
if [ "$RC" -eq 0 ]; then
    step "Done. New rules are active, no reboot needed."
else
    step "Update failed. Check your internet connection and try again."
fi
exit "$RC"
