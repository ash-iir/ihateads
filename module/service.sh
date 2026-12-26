#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# A zero-reboot install starts this script from the installer: drop the installer's
# variables (TMPDIR points at a removed dir, ZIPFILE names the flashed zip) so the daemon,
# the supervisor and every script they run see the same environment as after a boot.
unset TMPDIR ZIPFILE OUTFD MODPATH BOOTMODE ASH_STANDALONE MODID ZIP INSTALLER 2>/dev/null
# IHateAds service script (Magisk / KernelSU / APatch)
# Runs on late_start boot AND can be invoked immediately (IHATEADS_IMMEDIATE=1)
# from customize.sh for zero-reboot activation.

MODDIR="${0%/*}"
DATA_DIR="${IHATEADS_DATA_DIR:-/data/adb/ihateads}"
RUN_DIR="${IHATEADS_RUN_DIR:-/dev}"   # overridable for off-device tests only
PID_FILE="${DATA_DIR}/ihateadsd.pid"
BOOT_FILE="${DATA_DIR}/ihateadsd.boot"
DAEMON="${MODDIR}/bin/ihateadsd"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo 'unknown')"
RESTART_MARKER="${RUN_DIR}/.ihateads_restarting"
SUPERVISOR_PID_FILE="${RUN_DIR}/.ihateads_supervisor.pid"
# Daemon pid on tmpfs: always writable (a full /data can leave the file above empty) and gone
# after a reboot, so it can never name a process of an earlier boot.
RUN_PID_FILE="${RUN_DIR}/.ihateads_daemon.pid"

START_FAILED_MARKER="${RUN_DIR}/.ihateads_start_failed"
DEACTIVATED_MARKER="${RUN_DIR}/.ihateads_deactivated"

# True if /proc/<pid>/cmdline contains <text>. Uses `cat` in a command substitution
# (NUL bytes are dropped, so "sh\0/x/supervise.sh" reads "sh/x/supervise.sh").
# Never `tr '\0' ' ' < /proc/<pid>/cmdline`: if <pid> exits after the redirect opened
# the file, every read() returns ESRCH and toybox tr (Android's /system/bin/tr) loops
# on read() == -1 forever at 100% CPU (seen on CPH2653: 10 h CPU under iptables.sh sync).
pid_cmdline_has() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    _pch_c="$(cat "/proc/$1/cmdline" 2>/dev/null)"
    case "$_pch_c" in *"$2"*) return 0 ;; esac
    return 1
}

# Supervisor: moved to scripts/supervise.sh in v1.0.103 (a zero-reboot update replaces
# scripts/ as a new directory, so the long-running loop never reads a rewritten file).
# `service.sh --supervise` is kept as a shim for anything that still calls it.
if [ "$1" = "--supervise" ]; then
    [ -f "$MODDIR/scripts/supervise.sh" ] && exec sh "$MODDIR/scripts/supervise.sh"
    exit 0
fi

set_prop_desc() {
    prop="$MODDIR/module.prop"
    [ -f "$prop" ] || return 0
    awk -v d="$1" '/^description=/ { print "description=" d; next } { print }' "$prop" > "$prop.svc.tmp" 2>/dev/null \
        && mv -f "$prop.svc.tmp" "$prop" 2>/dev/null
    rm -f "$prop.svc.tmp" 2>/dev/null
}

# Stop a running supervisor (old in-file `service.sh --supervise` loop or scripts/supervise.sh)
# so the one started at the end of this run is always the code of the installed version.
stop_supervisor() {
    sup="$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null)"
    if [ -n "$sup" ] && [ "$sup" != "$$" ] && pid_cmdline_has "$sup" supervise; then
        kill "$sup" 2>/dev/null || true
        _w=0
        while [ "$_w" -lt 10 ] && kill -0 "$sup" 2>/dev/null; do
            sleep 0.1 2>/dev/null || sleep 1
            _w=$((_w + 1))
        done
        kill -0 "$sup" 2>/dev/null && kill -9 "$sup" 2>/dev/null || true
    fi
    rm -f "$SUPERVISOR_PID_FILE" 2>/dev/null
}

# First start after a reinstall (no config.json yet): restore the user data that uninstall.sh
# backed up (config, WireGuard profiles, site scripts, Root CA, switches). Lists re-download.
restore_from_backup() {
    [ -f "${DATA_DIR}/config.json" ] && return 0
    [ -f "$MODDIR/scripts/backup.sh" ] || return 0
    sh "$MODDIR/scripts/backup.sh" restore >&2 || true
}

# Start the supervisor (fails open + respawns if the daemon dies or stops answering).
# Also called on the failure exits below: stop_supervisor killed the old one, and without a
# supervisor a failed start (START_FAILED_MARKER) would never be retried until reboot.
start_supervisor() {
    [ "${IHATEADS_FROM_SUPERVISOR:-0}" != "1" ] || return 0
    [ -f "$MODDIR/scripts/supervise.sh" ] || return 0
    if command -v setsid >/dev/null 2>&1; then
        setsid sh "$MODDIR/scripts/supervise.sh" </dev/null >/dev/null 2>&1 &
    else
        nohup sh "$MODDIR/scripts/supervise.sh" </dev/null >/dev/null 2>&1 &
    fi
}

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

# Serialize overlapping service.sh runs so concurrent starts never kill each other's
# newly spawned daemon or delete RESTART_MARKER mid-restart.
SVC_LOCK_DIR="${RUN_DIR}/.ihateads_svc.lock"
acquire_svc_lock() {
    _n=0
    while ! mkdir "$SVC_LOCK_DIR" 2>/dev/null; do
        _lpid="$(cat "$SVC_LOCK_DIR/pid" 2>/dev/null)"
        if [ -n "$_lpid" ] && ! kill -0 "$_lpid" 2>/dev/null; then
            rm -rf "$SVC_LOCK_DIR" 2>/dev/null && [ ! -d "$SVC_LOCK_DIR" ] && continue
        fi
        if [ -n "$(find "$SVC_LOCK_DIR" -maxdepth 0 -mmin +2 2>/dev/null)" ]; then
            rm -rf "$SVC_LOCK_DIR" 2>/dev/null && [ ! -d "$SVC_LOCK_DIR" ] && continue
        fi
        _n=$((_n + 1))
        [ "$_n" -ge 60 ] && return 1
        sleep 0.5 2>/dev/null || sleep 1
    done
    echo "$$" > "$SVC_LOCK_DIR/pid" 2>/dev/null || true
    return 0
}

if ! acquire_svc_lock; then
    echo "[ihateads-service] another service.sh run is still active (lock busy 30s); skipping." >&2
    # Never leave the device without a watchdog (no-op while one is running).
    start_supervisor
    exit 0
fi
trap 'rm -f "$RESTART_MARKER" 2>/dev/null; rm -rf "$SVC_LOCK_DIR" 2>/dev/null' EXIT
trap 'exit 1' INT TERM HUP

# Only the run that holds the lock touches the supervisor, the switches and the backup.
if [ "${IHATEADS_FROM_SUPERVISOR:-0}" != "1" ]; then
    stop_supervisor
fi
rm -f "$DEACTIVATED_MARKER" 2>/dev/null
restore_from_backup

# Tell a running daemon / the supervisor that this is a restart.
touch "$RESTART_MARKER" 2>/dev/null || true
set_prop_desc "[🔄 Starting] Starting protection… | Ultra-lightweight Rust AdBlocker with WebUI"

# A live update killed in the middle of its swap: put back what is missing from the previous
# files, so the daemon, the supervisor and the fail-open scripts are all there.
if [ -d "$MODDIR/.iha_old" ]; then
    for _f in service.sh module.prop scripts bin; do
        if [ ! -e "$MODDIR/$_f" ] && [ -e "$MODDIR/.iha_old/$_f" ]; then
            mv -f "$MODDIR/.iha_old/$_f" "$MODDIR/$_f" 2>/dev/null
        fi
    done
    rm -rf "$MODDIR/.iha_old" 2>/dev/null
fi
rm -rf "$MODDIR/.iha_stage" 2>/dev/null

# Fail open during the restart, BEFORE the old daemon is killed (review a5 #1): the old
# daemon sees RESTART_MARKER and keeps its rules on SIGTERM, so killing it first left DNS
# redirected to dead ports for 1 s + the iptables lock wait. Also: the new daemon
# needs a few seconds to load filter lists before its DNS listeners bind. Leaving the redirect rules in place pointed
# DNS at closed ports for 3-10 s (IPv4: instant errors, IPv6 TPROXY: silent drops =
# full resolver timeouts). Rules are re-applied once the listeners are up.
if [ -f "$MODDIR/scripts/iptables.sh" ]; then
    sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
fi

# The new version failed after a live update (daemon missing, exited during its start, or died /
# hung later while the update is still on probation, see supervise.sh): put the previous version
# back once and start it. post_update + .iha_prev stay until the supervisor's first good health
# probe at least 2 min after the start. Every entry swapped is remembered: if any move fails,
# all of them are put back, so the module is never left mixed or without its scripts, and
# post_update stays for the next try. post_update goes only right before the exec, so a rolled
# back version that fails as well can never loop.
rollback_failed_update() {
    [ -f "${DATA_DIR}/post_update" ] && [ -s "$MODDIR/.iha_prev/bin/ihateadsd" ] \
        && [ -s "$MODDIR/.iha_prev/service.sh" ] && [ -s "$MODDIR/.iha_prev/module.prop" ] || return 0
    _bad_ver="$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -n 1)"
    rm -rf "$MODDIR/.iha_bad"
    mkdir -p "$MODDIR/.iha_bad" || return 0
    _rb_ok=1
    _rb_moved=""
    for _e in "$MODDIR"/.iha_prev/* "$MODDIR"/.iha_prev/.[!.]*; do
        [ -e "$_e" ] || continue
        _b="${_e##*/}"
        if [ -e "$MODDIR/$_b" ] && ! mv -f "$MODDIR/$_b" "$MODDIR/.iha_bad/$_b"; then
            _rb_ok=0
            break
        fi
        if ! mv -f "$_e" "$MODDIR/$_b"; then
            [ -e "$MODDIR/.iha_bad/$_b" ] && mv -f "$MODDIR/.iha_bad/$_b" "$MODDIR/$_b"
            _rb_ok=0
            break
        fi
        _rb_moved="$_rb_moved $_b"
    done
    if [ "$_rb_ok" -ne 1 ] || [ ! -s "$MODDIR/service.sh" ] || [ ! -s "$MODDIR/bin/ihateadsd" ]; then
        # Undo in reverse: each previous-version entry back into .iha_prev, the current one back.
        for _b in $_rb_moved; do
            mv -f "$MODDIR/$_b" "$MODDIR/.iha_prev/$_b" 2>/dev/null
            [ -e "$MODDIR/.iha_bad/$_b" ] && mv -f "$MODDIR/.iha_bad/$_b" "$MODDIR/$_b" 2>/dev/null
        done
        rmdir "$MODDIR/.iha_bad" 2>/dev/null
        echo "[ihateads-service] rollback to the previous version failed; current version kept, retried on the next start" >&2
        return 0
    fi
    rm -f "${DATA_DIR}/post_update"
    rm -rf "$MODDIR/.iha_bad" "$MODDIR/.iha_prev"
    echo "${_bad_ver:-unknown}" > "${DATA_DIR}/rolled_back_from" 2>/dev/null
    echo "[ihateads-service] new version ${_bad_ver} failed to start; previous version restored" >&2
    rm -f "$START_FAILED_MARKER" 2>/dev/null
    # exec keeps this PID and skips the EXIT trap: release the lock first, or the new run
    # finds it held by its own PID and gives up. RESTART_MARKER stays until that run ends.
    trap - EXIT INT TERM HUP
    rm -rf "$SVC_LOCK_DIR" 2>/dev/null
    IHATEADS_IMMEDIATE=1 exec sh "$MODDIR/service.sh"
}

# The supervisor respawns a daemon that died or stopped answering. While a live update is still
# on probation (post_update), that means the new version failed: roll back now.
if [ "${IHATEADS_RESPAWN:-0}" = "1" ] && [ -f "${DATA_DIR}/post_update" ]; then
    echo "[ihateads-service] daemon failed after a live update; rolling back" >&2
    rollback_failed_update
fi

# SIGTERM, then up to 5 s for its shutdown (settings flush, stats) before SIGKILL.
stop_old_daemon() {
    kill "$1" 2>/dev/null || return 0
    _w=0
    while [ $_w -lt 10 ] && kill -0 "$1" 2>/dev/null; do
        sleep 0.5 2>/dev/null || sleep 1
        _w=$((_w + 1))
    done
    kill -9 "$1" 2>/dev/null || true
}

# Stop any running ihateadsd instance from this boot (boot_id guard prevents killing unrelated
# processes if Android reused an old PID across reboots; the tmpfs pid file is per boot).
OLD_PID="$(cat "$RUN_PID_FILE" 2>/dev/null)"
if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null && pid_cmdline_has "$OLD_PID" ihateadsd; then
    stop_old_daemon "$OLD_PID"
    if [ -f "$MODDIR/scripts/iptables.sh" ]; then
        sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
    fi
fi
rm -f "$RUN_PID_FILE" 2>/dev/null
if [ -f "$PID_FILE" ]; then
    OLD_PID="$(cat "$PID_FILE" 2>/dev/null)"
    OLD_BOOT="$(cat "$BOOT_FILE" 2>/dev/null)"
    if [ -n "$OLD_PID" ] && [ "$OLD_BOOT" = "$BOOT_ID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
        stop_old_daemon "$OLD_PID"
        # The old daemon's own 30 s `iptables.sh sync` may have re-applied rules between the
        # stop above and its death: remove them again (idempotent, fail open).
        if [ -f "$MODDIR/scripts/iptables.sh" ]; then
            sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
        fi
    fi
    rm -f "$PID_FILE" "$BOOT_FILE"
fi

if [ ! -x "$DAEMON" ]; then
    chmod 0755 "$DAEMON" 2>/dev/null || true
fi

if [ ! -x "$DAEMON" ]; then
    echo "[ihateads-service] ERROR: Daemon binary not found or not executable: ${DAEMON}" >&2
    touch "$START_FAILED_MARKER" 2>/dev/null
    # The old daemon was stopped above, so never leave DNS redirected to nothing.
    if [ -f "$MODDIR/scripts/iptables.sh" ]; then
        sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
    fi
    rollback_failed_update
    start_supervisor
    exit 1
fi
# post_update stays until the daemon is up (below): a daemon that exits right after its start
# must still roll back.

# Original kernel network values of this boot (RAM only), saved before the daemon or the
# lines below change any, so Disable / Remove can put them back (supervise.sh, uninstall.sh).
if [ ! -f "${RUN_DIR}/.ihateads_sysctl.orig" ]; then
    for _k in net/ipv4/tcp_congestion_control net/ipv4/tcp_fastopen net/ipv4/tcp_low_latency net/ipv4/tcp_mtu_probing net/ipv4/tcp_slow_start_after_idle net/ipv4/tcp_timestamps net/ipv4/tcp_sack net/ipv4/tcp_window_scaling net/ipv4/tcp_ecn net/core/netdev_max_backlog net/core/default_qdisc; do
        _v="$(cat "/proc/sys/$_k" 2>/dev/null)"
        [ -n "$_v" ] && echo "$_k=$_v"
    done > "${RUN_DIR}/.ihateads_sysctl.orig.tmp" 2>/dev/null && mv -f "${RUN_DIR}/.ihateads_sysctl.orig.tmp" "${RUN_DIR}/.ihateads_sysctl.orig" 2>/dev/null
fi

# Start ihateadsd cleanly detached (setsid + nohup + /dev/null) for zero flash wear
# and so it never holds installer FDs open during zero-reboot flashes.
if command -v setsid >/dev/null 2>&1; then
    setsid nohup "$DAEMON" </dev/null >/dev/null 2>&1 &
else
    nohup "$DAEMON" </dev/null >/dev/null 2>&1 &
fi
DAEMON_PID=$!
echo "$DAEMON_PID" > "$RUN_PID_FILE" 2>/dev/null
# Legacy copy on /data (older scripts read it). Written via a temp file so a failed write
# never leaves an empty pid file behind.
if echo "$DAEMON_PID" > "$PID_FILE.tmp" 2>/dev/null && [ -s "$PID_FILE.tmp" ]; then
    mv -f "$PID_FILE.tmp" "$PID_FILE" 2>/dev/null
fi
rm -f "$PID_FILE.tmp" 2>/dev/null
echo "$BOOT_ID" > "$BOOT_FILE" 2>/dev/null
# Watchdog from now on, not only at the end: if a helper below hangs (cacert.sh, iptables.sh),
# a daemon that dies later still gets its redirects removed. While this run's RESTART_MARKER
# is fresh (< 2 min) the supervisor leaves the start alone; the calls further down find it
# running and do nothing.
start_supervisor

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
# iptables.sh itself only redirects to listeners it verifies are owned by the daemon,
# so this wait is about timing; correctness (fail open) does not depend on it.
# Ports from config.json with the same depth-aware reader iptables.sh uses (a nested key of
# the same name, e.g. in a proxy profile, never counts), range checked.
CFG_PORTS=""
if [ -f "${DATA_DIR}/config.json" ] && [ -f "$MODDIR/scripts/iptables.sh" ]; then
    CFG_PORTS="$(IHATEADS_IPT_LIB=1 IHATEADS_DATA_DIR="$DATA_DIR" sh -c '. "$1"; shift; json_get_top_scalars "$@"' \
        _ "$MODDIR/scripts/iptables.sh" dns_port dns6_port </dev/null 2>/dev/null)"
fi
# cfg_port <key> <default>: the port, or <default> when missing / not in 1-65535.
cfg_port() {
    _cp="$(printf '%s\n' "$CFG_PORTS" | sed -n "s/^$1=//p" | head -n 1)"
    case "$_cp" in ''|*[!0-9]*) echo "$2"; return 0 ;; esac
    _cp="${_cp#"${_cp%%[!0]*}"}"
    if [ -z "$_cp" ] || [ "${#_cp}" -gt 5 ] || [ "$_cp" -gt 65535 ]; then
        echo "$2"
    else
        echo "$_cp"
    fi
}
DNS_PORT_CFG="$(cfg_port dns_port 15353)"
DNS_PORT_HEX="$(printf '%04X' "$DNS_PORT_CFG")"
i=0
while [ $i -lt 60 ]; do
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    grep -qi ":${DNS_PORT_HEX} " /proc/net/udp 2>/dev/null && break
    sleep 0.5
    i=$((i + 1))
done
# Then give the IPv6 DNS listener (TPROXY target) up to 10 s more; if it is still not
# bound, iptables.sh leaves IPv6 DNS untouched and the daemon's 30 s sync adds it later.
DNS6_PORT_CFG="$(cfg_port dns6_port 15355)"
DNS6_PORT_HEX="$(printf '%04X' "$DNS6_PORT_CFG")"
i=0
while [ $i -lt 20 ] && [ -r /proc/net/udp6 ]; do
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    grep -qi ":${DNS6_PORT_HEX} " /proc/net/udp6 2>/dev/null && break
    sleep 0.5
    i=$((i + 1))
done

if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "[ihateads-service] ERROR: ihateadsd exited prematurely (PID ${DAEMON_PID}); removing redirect rules (fail open)" >&2
    rm -f "$PID_FILE" "$BOOT_FILE" "$RUN_PID_FILE"
    # Tell the supervisor this was a failure, not a deliberate stop (it retries within budget).
    touch "$START_FAILED_MARKER" 2>/dev/null
    set_prop_desc "[🔴 Stopped] Daemon failed to start, filtering off (fail open, internet OK) | Ultra-lightweight Rust AdBlocker with WebUI"
    # Rules from a previous run may still point DNS at the dead listener ports.
    # Tear them down so the phone keeps working internet without filtering.
    if [ -f "$MODDIR/scripts/iptables.sh" ]; then
        sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1
    fi
    rollback_failed_update
    start_supervisor
    exit 1
fi
# Started. After a live update, post_update and the previous version's copy stay until the
# supervisor's first good health probe at least 2 min after this start (it then deletes both),
# so a daemon that crashes, hangs or never answers later still rolls back. The new mtime starts
# that 2 min window now, not at install time.
if [ -f "${DATA_DIR}/post_update" ]; then
    touch "${DATA_DIR}/post_update" 2>/dev/null
else
    rm -rf "$MODDIR/.iha_prev" "$MODDIR/.iha_bad" 2>/dev/null
fi

# Issue #17: "system_ca_trust": false (WebUI: HTTPS Filtering -> System CA trust) or the
# disable_ca file = DNS-only mode. Then there is no CA to wait for; cacert.sh itself checks the
# setting (authoritative, brace-depth aware) and only removes IHateAds leftovers.
CA_TRUST_OFF=0
if [ -e "${DATA_DIR}/disable_ca" ] || grep -Eq '"system_ca_trust"[[:space:]]*:[[:space:]]*false' "${DATA_DIR}/config.json" 2>/dev/null; then
    CA_TRUST_OFF=1
fi

# Wait (max 8 s) on first install/boot for ihateadsd to generate cacerts/*.0 before mounting CA & applying iptables.
c=0
[ "$CA_TRUST_OFF" -eq 1 ] && c=16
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
# (with CA trust off this removes IHateAds's own CA / tmpfs / CT leftovers instead, and
# iptables.sh installs no HTTPS MITM redirect).
if [ -f "$MODDIR/scripts/cacert.sh" ]; then
    sh "$MODDIR/scripts/cacert.sh" </dev/null >/dev/null 2>&1 || true
fi

# Safe 5G & hotspot TCP tuning (preserve native default_qdisc=pfifo_fast and 16MB/8MB tcp_rmem/wmem)
sysctl -w net.ipv4.tcp_slow_start_after_idle=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_ecn=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_mtu_probing=0 >/dev/null 2>&1 || true

# Apply iptables/ip6tables redirection rules
if [ -f "$MODDIR/scripts/iptables.sh" ]; then
    sh "$MODDIR/scripts/iptables.sh" start </dev/null >/dev/null 2>&1
fi
rm -f "$START_FAILED_MARKER" 2>/dev/null

start_supervisor
