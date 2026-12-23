#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds supervisor (started by service.sh, one instance).
#
# The daemon's own watchdog cannot run when the daemon is dead (abort, OEM task killer,
# kill -9) or wedged (frozen cgroup, deadlocked runtime). Then the redirect rules would
# point DNS / browsers at closed or silent ports until reboot. This loop:
#   - fails open (removes the redirect rules) when the daemon is gone or unresponsive,
#     then respawns it (at most 3 times per 10 minutes);
#   - probes the daemon's health every 30 s (`ihateadsd --health`: API + DNS answer);
#   - ignores a stale restart marker (older than 2 min, same rule as the daemon);
#   - writes an honest module.prop description when it gives up;
#   - when the module is disabled / marked for removal, stops filtering right away and
#     removes the IHateAds CA from the user store + restores Certificate Transparency,
#     and starts it again if the module is re-enabled before a reboot.
#
# It lives in scripts/ (replaced as a whole directory on update, i.e. a new inode), so a
# zero-reboot update never rewrites the file this long-running shell is reading, and
# service.sh restarts the supervisor so the new code is used without a reboot.

SCRIPT_DIR="${0%/*}"
MODDIR="${SCRIPT_DIR%/scripts}"
[ "$MODDIR" = "$SCRIPT_DIR" ] && MODDIR="${SCRIPT_DIR}/.."
DATA_DIR="${IHATEADS_DATA_DIR:-/data/adb/ihateads}"
PID_FILE="${DATA_DIR}/ihateadsd.pid"
BOOT_FILE="${DATA_DIR}/ihateadsd.boot"
DAEMON="${MODDIR}/bin/ihateadsd"
RUN_DIR="${IHATEADS_RUN_DIR:-/dev}"   # overridable for off-device tests only
RESTART_MARKER="${RUN_DIR}/.ihateads_restarting"
START_FAILED_MARKER="${RUN_DIR}/.ihateads_start_failed"
DEACTIVATED_MARKER="${RUN_DIR}/.ihateads_deactivated"
SUPERVISOR_PID_FILE="${RUN_DIR}/.ihateads_supervisor.pid"
USER_CACERTS="${IHATEADS_USER_CACERTS:-/data/misc/user/0/cacerts-added}"

TICK="${IHATEADS_SUP_TICK:-5}"   # seconds between liveness checks
HEALTH_EVERY=6         # health probe every 6 ticks (30 s)
HEALTH_FAILS_MAX=2     # consecutive failed probes before failing open (~60 s)
RESPAWN_MAX=3
RESPAWN_WINDOW=600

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

log() {
    echo "[ihateads-supervisor] $*" >&2
}

set_prop_desc() {
    for prop in "$MODDIR/module.prop"; do
        [ -f "$prop" ] || continue
        if grep -q '^description=' "$prop" 2>/dev/null; then
            awk -v d="$1" '/^description=/ { print "description=" d; next } { print }' "$prop" > "$prop.sup.tmp" 2>/dev/null \
                && mv -f "$prop.sup.tmp" "$prop" 2>/dev/null
            rm -f "$prop.sup.tmp" 2>/dev/null
        fi
    done
}

# run_bounded <secs> <cmd...>: run a child with a deadline (v1.0.123). The supervisor is the
# last-resort watchdog, so it must never block forever on a hung script. The child runs in
# its own session (setsid) and on timeout the WHOLE group is killed, grandchildren included
# (a plain `timeout` kills only the direct child and would orphan e.g. a stuck `tr`). The
# daemon started by service.sh uses its own `setsid`, so it is never in this group.
# Returns the child's exit code, or 124 on timeout.
run_bounded() {
    _rb_t="$1"; shift
    case "$_rb_t" in ''|*[!0-9]*) _rb_t=120 ;; esac
    if command -v setsid >/dev/null 2>&1; then
        setsid "$@" </dev/null >/dev/null 2>&1 &
    else
        "$@" </dev/null >/dev/null 2>&1 &
    fi
    _rb_p=$!
    _rb_i=0
    _rb_max=$((_rb_t * 2))
    while kill -0 "$_rb_p" 2>/dev/null; do
        # A finished child that is not yet reaped is a zombie: stop polling, wait reaps it.
        case "$(sed -n 's/^[0-9]* (.*) \([A-Za-z]\) .*/\1/p' "/proc/$_rb_p/stat" 2>/dev/null)" in Z|'') break ;; esac
        if [ "$_rb_i" -ge "$_rb_max" ]; then
            log "$1 ${2:-} ${3:-} timed out after ${_rb_t}s; killing its process group"
            kill -KILL "-$_rb_p" 2>/dev/null || kill -KILL "$_rb_p" 2>/dev/null
            wait "$_rb_p" 2>/dev/null
            return 124
        fi
        sleep 0.5 2>/dev/null || sleep 1
        _rb_i=$((_rb_i + 1))
    done
    wait "$_rb_p" 2>/dev/null
}

ipt() {
    [ -f "$MODDIR/scripts/iptables.sh" ] && run_bounded 120 sh "$MODDIR/scripts/iptables.sh" "$@"
}

fail_open() {
    ipt stop
}

# A PID from the pid file is ours only if it is alive, not a zombie and is ihateadsd
# (catches PID reuse after the daemon died).
daemon_alive() {
    _p="$1"
    case "$_p" in ''|*[!0-9]*) return 1 ;; esac
    kill -0 "$_p" 2>/dev/null || return 1
    pid_cmdline_has "$_p" ihateadsd || return 1
    _st="$(sed -n 's/^[0-9]* (.*) \([A-Za-z]\) .*/\1/p' "/proc/$_p/stat" 2>/dev/null)"
    [ "$_st" != "Z" ]
}

# Move a (possibly cgroup-frozen) process to the root cgroups so signals are delivered.
thaw_pid() {
    for cg in /sys/fs/cgroup/cgroup.procs /dev/freezer/cgroup.procs /dev/cpuctl/cgroup.procs \
        /dev/cpuset/cgroup.procs /dev/blkio/cgroup.procs /dev/stune/cgroup.procs; do
        [ -w "$cg" ] && echo "$1" > "$cg" 2>/dev/null
    done
    kill -CONT "$1" 2>/dev/null
}

stop_daemon() {
    _p="$1"
    daemon_alive "$_p" || return 0
    thaw_pid "$_p"
    kill "$_p" 2>/dev/null
    _i=0
    while [ "$_i" -lt 6 ] && daemon_alive "$_p"; do
        sleep 0.5 2>/dev/null || sleep 1
        _i=$((_i + 1))
    done
    daemon_alive "$_p" && kill -9 "$_p" 2>/dev/null
    return 0
}

# Only call `--health` on a binary that supports it: an older ihateadsd ignores unknown
# arguments and would start a second daemon.
HEALTH_SUPPORTED=0
HEALTH_BIN_STAMP=""
refresh_health_support() {
    _stamp="$(ls -l "$DAEMON" 2>/dev/null)"
    [ "$_stamp" = "$HEALTH_BIN_STAMP" ] && return 0
    HEALTH_BIN_STAMP="$_stamp"
    HEALTH_SUPPORTED=0
    "$DAEMON" --help 2>/dev/null </dev/null | grep -q -- '--health' && HEALTH_SUPPORTED=1
}

# 0 = healthy or unknown, 1 = unresponsive (neither API nor DNS answered)
probe_health() {
    refresh_health_support
    [ "$HEALTH_SUPPORTED" -eq 1 ] || return 0
    if command -v timeout >/dev/null 2>&1; then
        timeout 15 "$DAEMON" --health </dev/null >/dev/null 2>&1
    else
        "$DAEMON" --health </dev/null >/dev/null 2>&1
    fi
    rc=$?
    # 1 = no answer from API nor DNS; 124/137/143 = the probe itself hung (timeout)
    case "$rc" in
        1|124|137|143) return 1 ;;
    esac
    return 0
}

marker_fresh() {
    [ -e "$1" ] || return 1
    # Same rule as the daemon (main.rs): a marker older than 2 minutes is stale
    # (service.sh was SIGKILLed before its EXIT trap ran).
    if [ -n "$(find "$1" -maxdepth 0 -mmin +2 2>/dev/null)" ]; then
        rm -f "$1" 2>/dev/null
        return 1
    fi
    return 0
}

module_off() {
    [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]
}

# Module disabled or marked for removal: Magisk/KernelSU will not start it after the
# next reboot, and no script of a disabled module runs then. Clean up now so trust
# changes do not linger (finding 13) and stop filtering in a fail-open way.
deactivate() {
    log "module disabled/removed: stopping daemon, removing rules, CA and CT changes"
    touch "$DEACTIVATED_MARKER" 2>/dev/null
    stop_daemon "$(cat "$PID_FILE" 2>/dev/null)"
    rm -f "$PID_FILE" "$BOOT_FILE" 2>/dev/null
    fail_open
    [ -f "$MODDIR/scripts/wireguard.sh" ] && run_bounded 90 sh "$MODDIR/scripts/wireguard.sh" stop
    if [ -d "$DATA_DIR/cacerts" ] && [ -d "$USER_CACERTS" ]; then
        for cert in "$DATA_DIR"/cacerts/*.0; do
            [ -f "$cert" ] || continue
            rm -f "$USER_CACERTS/${cert##*/}" 2>/dev/null
        done
    fi
    if command -v device_config >/dev/null 2>&1; then
        device_config delete network_security com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled >/dev/null 2>&1
        device_config delete network_security CertificateTransparencyLogList__service_enabled >/dev/null 2>&1
    fi
    # Non-destructive CA/CT cleanup across init, zygotes, and running app namespaces:
    # remove only IHateAds certs if other CAs share the tmpfs.
    _iha_certs="5047564e.0"
    if [ -d "$DATA_DIR/cacerts" ]; then
        for _c in "$DATA_DIR"/cacerts/*.0; do
            [ -f "$_c" ] || continue
            _cn="${_c##*/}"
            case " $_iha_certs " in *" $_cn "*) ;; *) _iha_certs="$_iha_certs $_cn" ;; esac
        done
    fi
    # v1.0.127: custom / user CAs IHateAds put into the system store (never the user stores).
    for _l in "$DATA_DIR/cacerts_injected.list" "$DATA_DIR/cacerts_dropped.list"; do
        [ -f "$_l" ] || continue
        while IFS= read -r _cn || [ -n "$_cn" ]; do
            case "$_cn" in [0-9a-f]*.[0-9]*) ;; *) continue ;; esac
            case " $_iha_certs " in *" $_cn "*) ;; *) _iha_certs="$_iha_certs $_cn" ;; esac
        done < "$_l"
    done
    _apex_stock=""
    for _cand in /apex/com.android.conscrypt@*/cacerts; do
        [ -d "$_cand" ] || continue
        _cnt="$(ls -1 "$_cand" 2>/dev/null | wc -l | tr -d ' ')"
        if [ "${_cnt:-0}" -ge 50 ] 2>/dev/null; then
            _apex_stock="$_cand"
            break
        fi
    done
    _other_certs=""
    for _mc in /data/adb/modules/*/system/etc/security/cacerts/*.[0-9]*; do
        [ -f "$_mc" ] || continue
        case "$_mc" in */modules/ihateads/*) continue ;; esac
        _mn="${_mc##*/}"
        case " $_other_certs " in *" $_mn "*) ;; *) _other_certs="$_other_certs $_mn" ;; esac
    done
    # CT dir: only IHateAds's own overlay comes off (same rule as cacert.sh --remove).
    _ct_fn="$(cat <<'CTFN_EOF'
# Owner of the TOP mount on the CT dir in this namespace: ours (IHateAds tmpfs, source name
# ihateads_ct), legacy (IHateAds tmpfs from <= v1.0.118: unnamed, ro, mode 555 - only counted
# as ours while it is empty), foreign (another module / the system) or none.
ct_owner() {
    awk -v m="/data/misc/keychain/ct" '
    $5 == m {
        f = ""; s = ""; so = "";
        for (i = 7; i <= NF; i++) if ($i == "-") { f = $(i + 1); s = $(i + 2); so = $(i + 3); break }
        t = "foreign";
        if (f == "tmpfs" && s == "ihateads_ct") t = "ours";
        else if (f == "tmpfs" && s == "tmpfs" && so ~ /(^|,)mode=0?555(,|$)/ && $6 ~ /^ro(,|$)/) t = "legacy";
        n++; id[n] = $1; par[n] = $2; typ[n] = t;
    }
    END {
        top = "none";
        for (a = 1; a <= n; a++) {
            covered = 0;
            for (b = 1; b <= n; b++) if (b != a && par[b] == id[a]) covered = 1;
            if (!covered) top = typ[a];
        }
        print top;
    }' /proc/self/mountinfo 2>/dev/null
}
# Unmount only IHateAds's own CT overlay(s) from the top of the stack; anything another
# module mounted there (or under ours) stays. Returns 0 when something was unmounted.
ct_unmount_ours() {
    _ctd=1
    while :; do
        case "$(ct_owner)" in
            ours) ;;
            legacy) [ -z "$(ls -A /data/misc/keychain/ct 2>/dev/null)" ] || break ;;
            *) break ;;
        esac
        umount -l /data/misc/keychain/ct 2>/dev/null || break
        _ctd=0
    done
    return "$_ctd"
}
CTFN_EOF
)"
    _ca_cleanup_ns='
    iha="$1"; stock="$2"; other="$3"
    ct_unmount_ours || true
    for mp in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
        grep -Eq " $mp .* - tmpfs " /proc/self/mountinfo 2>/dev/null || continue
        for c in $iha; do
            rm -f "$mp/$c" 2>/dev/null || true
        done
        keep_tmpfs=0
        for c in $other; do
            if [ -f "$mp/$c" ]; then
                keep_tmpfs=1
                break
            fi
        done
        if [ "$keep_tmpfs" -eq 0 ] && [ "$mp" = "/apex/com.android.conscrypt/cacerts" ] && [ -n "$stock" ] && [ -d "$stock" ]; then
            for f in "$mp"/*.[0-9]*; do
                [ -f "$f" ] || continue
                if [ ! -e "$stock/${f##*/}" ]; then
                    keep_tmpfs=1
                    break
                fi
            done
        fi
        if [ "$keep_tmpfs" -eq 0 ]; then
            while grep -Eq " $mp .* - tmpfs " /proc/self/mountinfo 2>/dev/null; do
                umount -l "$mp" 2>/dev/null || break
            done
        fi
    done
    '
    _seen_ns=""
    if command -v nsenter >/dev/null 2>&1; then
        for _ns_path in /proc/1/ns/mnt /proc/[0-9]*/ns/mnt; do
            [ -r "$_ns_path" ] || continue
            _pid="${_ns_path#/proc/}"; _pid="${_pid%/ns/mnt}"
            grep -Eq ' (/data/misc/keychain/ct|/system/etc/security/cacerts|/apex/com\.android\.conscrypt/cacerts) .* - tmpfs ' "/proc/${_pid}/mountinfo" 2>/dev/null || continue
            _ns_id="$(readlink "$_ns_path" 2>/dev/null)" || continue
            case " $_seen_ns " in *" $_ns_id "*) continue ;; esac
            _seen_ns="$_seen_ns $_ns_id"
            nsenter --mount="$_ns_path" -- sh -c "$_ct_fn
$_ca_cleanup_ns" sh "$_iha_certs" "$_apex_stock" "$_other_certs" 2>/dev/null || true
        done
    else
        sh -c "$_ct_fn
$_ca_cleanup_ns" sh "$_iha_certs" "$_apex_stock" "$_other_certs" 2>/dev/null || true
    fi
    if command -v am >/dev/null 2>&1 && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
        am broadcast -a android.security.action.TRUST_STORE_CHANGED >/dev/null 2>&1 || true
    fi
    set_prop_desc "[⏸️ Off] Module disabled: filtering stopped, internet untouched | Ultra-lightweight Rust AdBlocker with WebUI"
}

reactivate() {
    log "module re-enabled: starting IHateAds again"
    rm -f "$DEACTIVATED_MARKER" 2>/dev/null
    run_bounded 300 env IHATEADS_IMMEDIATE=1 IHATEADS_FROM_SUPERVISOR=1 sh "$MODDIR/service.sh"
}

# ---------------------------------------------------------------------------
old="$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null)"
if [ -n "$old" ] && [ "$old" != "$$" ] && pid_cmdline_has "$old" supervise; then
    exit 0
fi
echo $$ > "$SUPERVISOR_PID_FILE"
trap 'if [ "$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null)" = "$$" ]; then rm -f "$SUPERVISOR_PID_FILE" 2>/dev/null; fi' EXIT
trap 'exit 0' INT TERM HUP

respawns=0
window_start=$(date +%s)
ticks=0
health_fails=0
off_seen=0
gave_up=0

while true; do
    sleep "$TICK"
    ticks=$((ticks + 1))

    # Module files gone (uninstalled while running): stop supervising.
    [ -f "$MODDIR/service.sh" ] || [ -f "$MODDIR/scripts/supervise.sh" ] || break

    # Disabled / marked for removal (two ticks in a row, so a transient state during an
    # update never triggers it).
    if module_off; then
        off_seen=$((off_seen + 1))
        if [ "$off_seen" -ge 2 ] && [ ! -e "$DEACTIVATED_MARKER" ]; then
            deactivate
        fi
        continue
    fi
    off_seen=0
    if [ -e "$DEACTIVATED_MARKER" ]; then
        reactivate
        continue
    fi

    # A deliberate restart is in progress (service.sh re-run, self-update): leave it alone.
    marker_fresh "$RESTART_MARKER" && continue

    pid="$(cat "$PID_FILE" 2>/dev/null)"
    if [ -z "$pid" ]; then
        # No pid file = stopped on purpose (uninstall / user stop) unless the last start
        # failed: then keep retrying within the respawn budget.
        [ -e "$START_FAILED_MARKER" ] || continue
    elif daemon_alive "$pid"; then
        if [ $((ticks % HEALTH_EVERY)) -eq 0 ]; then
            if probe_health; then
                health_fails=0
                continue
            fi
            health_fails=$((health_fails + 1))
            log "health probe failed (${health_fails}/${HEALTH_FAILS_MAX})"
            [ "$health_fails" -lt "$HEALTH_FAILS_MAX" ] && continue
            # Alive but unresponsive: fail open FIRST, then replace it.
            log "daemon ${pid} unresponsive: removing redirect rules (fail open) and restarting it"
            fail_open
            stop_daemon "$pid"
        else
            continue
        fi
    fi
    health_fails=0

    now=$(date +%s)
    if [ $((now - window_start)) -gt "$RESPAWN_WINDOW" ]; then respawns=0; window_start=$now; gave_up=0; fi
    # Already failed open and out of respawns: nothing to do until the window resets.
    [ "$gave_up" -eq 1 ] && [ -z "$pid" ] && continue

    # Daemon died / is wedged / never started: fail open first so the phone keeps internet.
    fail_open
    rm -f "$PID_FILE" "$BOOT_FILE"
    if [ "$respawns" -lt "$RESPAWN_MAX" ]; then
        respawns=$((respawns + 1))
        log "respawning daemon (${respawns}/${RESPAWN_MAX})"
        run_bounded 300 env IHATEADS_IMMEDIATE=1 IHATEADS_FROM_SUPERVISOR=1 sh "$MODDIR/service.sh"
    elif [ "$gave_up" -eq 0 ]; then
        gave_up=1
        # Retry after the window even though there is no pid file any more.
        touch "$START_FAILED_MARKER" 2>/dev/null
        log "daemon keeps failing; giving up until the 10 min window resets (rules removed, internet untouched)"
        set_prop_desc "[🔴 Stopped] Daemon failed, filtering off (fail open, internet OK). Retrying in 10 min | Ultra-lightweight Rust AdBlocker with WebUI"
    fi
done
if [ "$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null)" = "$$" ]; then
    rm -f "$SUPERVISOR_PID_FILE" 2>/dev/null
fi
exit 0
