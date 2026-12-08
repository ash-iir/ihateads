#!/system/bin/sh
# IHateAds service script (Magisk / KernelSU / APatch)
# Runs on late_start boot AND can be invoked immediately (IHATEADS_IMMEDIATE=1)
# from customize.sh for zero-reboot activation.

MODDIR="${0%/*}"
DATA_DIR="/data/adb/ihateads"
PID_FILE="${DATA_DIR}/ihateadsd.pid"
BOOT_FILE="${DATA_DIR}/ihateadsd.boot"
DAEMON="${MODDIR}/bin/ihateadsd"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo 'unknown')"
RESTART_MARKER="/dev/.ihateads_restarting"
SUPERVISOR_PID_FILE="/dev/.ihateads_supervisor.pid"

# ---------------------------------------------------------------------------
# Supervisor mode (`service.sh --supervise`): the daemon's own watchdog cannot run
# when the daemon is dead (abort, OEM task killer, kill -9). Then the redirect
# rules would point DNS at closed ports until reboot. This tiny loop fails open
# (removes the rules) and respawns the daemon, at most 3 times per 10 minutes.
# ---------------------------------------------------------------------------
if [ "$1" = "--supervise" ]; then
    old="$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null)"
    if [ -n "$old" ] && [ "$old" != "$$" ] && tr '\0' ' ' < "/proc/$old/cmdline" 2>/dev/null | grep -q -- '--supervise'; then
        exit 0
    fi
    echo $$ > "$SUPERVISOR_PID_FILE"
    respawns=0; window_start=$(date +%s)
    while true; do
        sleep 5
        # The module was disabled/removed: stop supervising.
        [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ] || [ ! -f "$MODDIR/service.sh" ] && break
        # A deliberate restart is in progress (service.sh re-run, self-update): leave it alone.
        [ -e "$RESTART_MARKER" ] && continue
        pid="$(cat "$PID_FILE" 2>/dev/null)"
        # No pid file = stopped on purpose (uninstall / user stop): nothing to supervise.
        [ -z "$pid" ] && continue
        kill -0 "$pid" 2>/dev/null && continue
        # Daemon died unexpectedly: fail open first so the phone keeps internet.
        sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
        rm -f "$PID_FILE" "$BOOT_FILE"
        now=$(date +%s)
        if [ $((now - window_start)) -gt 600 ]; then respawns=0; window_start=$now; fi
        if [ "$respawns" -lt 3 ]; then
            respawns=$((respawns + 1))
            IHATEADS_IMMEDIATE=1 IHATEADS_FROM_SUPERVISOR=1 sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1
        fi
    done
    rm -f "$SUPERVISOR_PID_FILE"
    exit 0
fi

# Wait for Android boot completion unless invoked in zero-reboot immediate mode
if [ "${IHATEADS_IMMEDIATE:-0}" != "1" ]; then
    while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
        sleep 2
    done
    # Brief settle delay for storage and networking
    sleep 2
fi

mkdir -p "${DATA_DIR}/cacerts" "${DATA_DIR}/lists"

# RAM-only logs (zero flash wear): clean up any legacy disk logs or leftover update.zip
rm -f "${DATA_DIR}/ihateadsd.log" "${DATA_DIR}/ihateadsd.log.old" "${DATA_DIR}/cacert.log" "${DATA_DIR}/update.zip" 2>/dev/null || true

# Tell a running daemon / the supervisor that this is a restart.
touch "$RESTART_MARKER" 2>/dev/null || true
trap 'rm -f "$RESTART_MARKER" 2>/dev/null' EXIT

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

# Fail open during the restart: the new daemon needs a few seconds to load filter
# lists before its DNS listeners bind. Leaving the redirect rules in place pointed
# DNS at closed ports for 3-10 s (IPv4: instant errors, IPv6 TPROXY: silent drops =
# full resolver timeouts). Rules are re-applied once the listeners are up.
if [ -f "$MODDIR/scripts/iptables.sh" ]; then
    sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
fi

if [ ! -x "$DAEMON" ]; then
    chmod 0755 "$DAEMON" 2>/dev/null || true
fi

if [ ! -x "$DAEMON" ]; then
    echo "[ihateads-service] ERROR: Daemon binary not found or not executable: ${DAEMON}" >&2
    # The old daemon was stopped above, so never leave DNS redirected to nothing.
    if [ -f "$MODDIR/scripts/iptables.sh" ]; then
        sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
    fi
    exit 1
fi

# Start ihateadsd cleanly detached (setsid + nohup + /dev/null) for zero flash wear
# and so it never holds installer FDs open during zero-reboot flashes.
if command -v setsid >/dev/null 2>&1; then
    setsid nohup "$DAEMON" </dev/null >/dev/null 2>&1 &
else
    nohup "$DAEMON" </dev/null >/dev/null 2>&1 &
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

# Wait (max 30 s) until the DNS listener is bound before redirecting DNS to it.
# 15353 = 0x3BF9 in /proc/net/udp (port read from config when set).
DNS_PORT_CFG="$(grep -o '"dns_port"[[:space:]]*:[[:space:]]*[0-9]*' "${DATA_DIR}/config.json" 2>/dev/null | grep -o '[0-9]*$')"
DNS_PORT_HEX="$(printf '%04X' "${DNS_PORT_CFG:-15353}")"
i=0
while [ $i -lt 60 ]; do
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    grep -qi ":${DNS_PORT_HEX} " /proc/net/udp 2>/dev/null && break
    sleep 0.5
    i=$((i + 1))
done

if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "[ihateads-service] ERROR: ihateadsd exited prematurely (PID ${DAEMON_PID}); removing redirect rules (fail open)" >&2
    rm -f "$PID_FILE" "$BOOT_FILE"
    # Rules from a previous run may still point DNS at the dead listener ports.
    # Tear them down so the phone keeps working internet without filtering.
    if [ -f "$MODDIR/scripts/iptables.sh" ]; then
        sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
    fi
    exit 1
fi

# Wait (max 8 s) on first install/boot for ihateadsd to generate cacerts/*.0 before mounting CA & applying iptables.
c=0
while [ $c -lt 16 ]; do
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    has_ca=0
    for ca_f in "${DATA_DIR}/cacerts/"*.0; do
        if [ -f "$ca_f" ]; then
            has_ca=1
            break
        fi
    done
    [ "$has_ca" -eq 1 ] && break
    sleep 0.5
    c=$((c + 1))
done

# Mount Root CA into system trust store & Android 14-17 Conscrypt APEX synchronously BEFORE iptables MITM redirect
if [ -f "$MODDIR/scripts/cacert.sh" ]; then
    sh "$MODDIR/scripts/cacert.sh" </dev/null >/dev/null 2>&1 || true
fi

# Apply iptables/ip6tables redirection rules
if [ -f "$MODDIR/scripts/iptables.sh" ]; then
    sh "$MODDIR/scripts/iptables.sh" start </dev/null >/dev/null 2>&1
fi

# Start the supervisor once (fails open + respawns if the daemon ever dies).
if [ "${IHATEADS_FROM_SUPERVISOR:-0}" != "1" ]; then
    if command -v setsid >/dev/null 2>&1; then
        setsid sh "$MODDIR/service.sh" --supervise </dev/null >/dev/null 2>&1 &
    else
        nohup sh "$MODDIR/service.sh" --supervise </dev/null >/dev/null 2>&1 &
    fi
fi
