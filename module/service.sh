#!/system/bin/sh
# IHateAds service script (Magisk / KernelSU / APatch)
# Runs on late_start boot AND can be invoked immediately (IHATEADS_IMMEDIATE=1)
# from customize.sh for zero-reboot activation.

MODDIR="${0%/*}"
DATA_DIR="/data/adb/ihateads"
PID_FILE="${DATA_DIR}/ihateadsd.pid"
BOOT_FILE="${DATA_DIR}/ihateadsd.boot"
LOG_FILE="${DATA_DIR}/ihateadsd.log"
DAEMON="${MODDIR}/bin/ihateadsd"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo 'unknown')"

# Wait for Android boot completion unless invoked in zero-reboot immediate mode
if [ "${IHATEADS_IMMEDIATE:-0}" != "1" ]; then
    while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
        sleep 2
    done
    # Brief settle delay for storage and networking
    sleep 2
fi

mkdir -p "${DATA_DIR}/cacerts" "${DATA_DIR}/lists"

# Rotate log if > 1 MB
if [ -f "$LOG_FILE" ]; then
    LOG_SIZE="$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)"
    if [ "$LOG_SIZE" -gt 1048576 ] 2>/dev/null; then
        mv -f "$LOG_FILE" "${LOG_FILE}.old" 2>/dev/null || : > "$LOG_FILE"
    fi
fi

# Stop any running ihateadsd instance from this boot (boot_id guard prevents killing unrelated
# processes if Android reused an old PID across reboots).
if [ -f "$PID_FILE" ]; then
    OLD_PID="$(cat "$PID_FILE" 2>/dev/null)"
    OLD_BOOT="$(cat "$BOOT_FILE" 2>/dev/null)"
    if [ -n "$OLD_PID" ] && [ "$OLD_BOOT" = "$BOOT_ID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
        kill "$OLD_PID" 2>/dev/null || true
        sleep 1
        kill -9 "$OLD_PID" 2>/dev/null || true
    fi
    rm -f "$PID_FILE" "$BOOT_FILE"
fi

if [ ! -x "$DAEMON" ]; then
    chmod 0755 "$DAEMON" 2>/dev/null || true
fi

if [ ! -x "$DAEMON" ]; then
    echo "[ihateads-service] ERROR: Daemon binary not found or not executable: ${DAEMON}" >> "$LOG_FILE"
    exit 1
fi

# Start ihateadsd cleanly detached (setsid + nohup + closed stdin/stdout/stderr) so it never
# holds installer FDs open during zero-reboot flashes and survives parent shell exit.
echo "[ihateads-service] Starting ${DAEMON} at $(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'boot')" >> "$LOG_FILE"
if command -v setsid >/dev/null 2>&1; then
    setsid nohup "$DAEMON" </dev/null >> "$LOG_FILE" 2>&1 &
else
    nohup "$DAEMON" </dev/null >> "$LOG_FILE" 2>&1 &
fi
DAEMON_PID=$!
echo "$DAEMON_PID" > "$PID_FILE"
echo "$BOOT_ID" > "$BOOT_FILE"

# Belt-and-suspenders: protect daemon from LMKD and move out of any app/top-app cgroups
echo -1000 > "/proc/${DAEMON_PID}/oom_score_adj" 2>/dev/null || true
for cg in \
    /sys/fs/cgroup/cgroup.procs \
    /dev/freezer/cgroup.procs \
    /dev/cpuctl/cgroup.procs \
    /dev/cpuset/cgroup.procs \
    /dev/blkio/cgroup.procs \
    /dev/stune/cgroup.procs; do
    [ -w "$cg" ] && echo "$DAEMON_PID" > "$cg" 2>/dev/null || true
done

# Give daemon a moment to bind listeners and generate Root CA if first run
sleep 2

if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "[ihateads-service] ERROR: ihateadsd exited prematurely (PID ${DAEMON_PID})" >> "$LOG_FILE"
    rm -f "$PID_FILE" "$BOOT_FILE"
    exit 1
fi

# Mount Root CA into system trust store & Android 14-17 Conscrypt APEX (also propagates to zygote)
if [ -f "$MODDIR/scripts/cacert.sh" ]; then
    sh "$MODDIR/scripts/cacert.sh" </dev/null >> "${DATA_DIR}/cacert.log" 2>&1 || true
fi

# Apply iptables/ip6tables redirection rules
if [ -f "$MODDIR/scripts/iptables.sh" ]; then
    sh "$MODDIR/scripts/iptables.sh" start </dev/null >> "$LOG_FILE" 2>&1
fi
