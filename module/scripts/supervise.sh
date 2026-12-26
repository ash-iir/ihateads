#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds supervisor (started by service.sh, one instance).
#
# The daemon's own watchdog cannot run when the daemon is dead (abort, OEM task killer,
# kill -9) or wedged (frozen cgroup, deadlocked runtime). Then the redirect rules would
# point DNS / browsers at closed or silent ports until reboot. This loop:
#   - fails open (removes the redirect rules, and the WireGuard routing while the kill switch
#     is off) when the daemon is gone or unresponsive, then respawns it (at most 3 times per
#     10 minutes); copies of the scripts on tmpfs keep this working when the module files
#     are gone;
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
# Daemon pid on tmpfs (service.sh writes it next to the legacy file on /data, whose write can
# fail on a full /data and leave it empty).
RUN_PID_FILE="${RUN_DIR}/.ihateads_daemon.pid"
# Fail-open copies of iptables.sh / wireguard.sh on tmpfs, so the redirect and tunnel rules can
# still be removed when the module files are gone (failed update, module dir deleted).
FAILOPEN_DIR="${RUN_DIR}/ihateads"
RESTART_MARKER="${RUN_DIR}/.ihateads_restarting"
START_FAILED_MARKER="${RUN_DIR}/.ihateads_start_failed"
# Written by `iptables.sh stop` until it has verified that no redirect is left (busy xtables lock).
IPT_DIRTY="${RUN_DIR}/.ihateads_ipt.dirty"
# Same for `wireguard.sh stop` / `failopen` (tunnel chains and the kill switch).
WG_DIRTY="${RUN_DIR}/.ihateads_wg.dirty"
DEACTIVATED_MARKER="${RUN_DIR}/.ihateads_deactivated"
SUPERVISOR_PID_FILE="${RUN_DIR}/.ihateads_supervisor.pid"
USER_CACERTS="${IHATEADS_USER_CACERTS:-/data/misc/user/0/cacerts-added}"

TICK="${IHATEADS_SUP_TICK:-5}"   # seconds between liveness checks
HEALTH_EVERY=6         # health probe every 6 ticks (30 s)
HEALTH_FAILS_MAX=2     # consecutive failed probes before failing open (~60 s); Advanced setting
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
    prop="$MODDIR/module.prop"
    [ -f "$prop" ] || return 0
    if grep -q '^description=' "$prop" 2>/dev/null; then
        awk -v d="$1" '/^description=/ { print "description=" d; next } { print }' "$prop" > "$prop.sup.tmp" 2>/dev/null \
            && mv -f "$prop.sup.tmp" "$prop" 2>/dev/null
        rm -f "$prop.sup.tmp" 2>/dev/null
    fi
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

# Copy the scripts the fail-open path needs to tmpfs (once per supervisor start: a zero-reboot
# update restarts the supervisor, so the copies always match the installed version).
cache_failopen_scripts() {
    mkdir -p "$FAILOPEN_DIR" 2>/dev/null || return 0
    chmod 0700 "$FAILOPEN_DIR" 2>/dev/null
    for _cf in iptables.sh wireguard.sh; do
        [ -s "$MODDIR/scripts/$_cf" ] || continue
        cp -f "$MODDIR/scripts/$_cf" "$FAILOPEN_DIR/.$_cf.tmp" 2>/dev/null \
            && mv -f "$FAILOPEN_DIR/.$_cf.tmp" "$FAILOPEN_DIR/$_cf" 2>/dev/null
        rm -f "$FAILOPEN_DIR/.$_cf.tmp" 2>/dev/null
    done
}

# script_path <name>: the module's copy, else the tmpfs copy (empty when neither exists).
script_path() {
    if [ -f "$MODDIR/scripts/$1" ]; then
        echo "$MODDIR/scripts/$1"
    elif [ -f "$FAILOPEN_DIR/$1" ]; then
        echo "$FAILOPEN_DIR/$1"
    fi
}

ipt() {
    _ipt_sh="$(script_path iptables.sh)"
    [ -n "$_ipt_sh" ] && run_bounded 120 sh "$_ipt_sh" "$@"
}

# Fail open: remove the redirect rules, and the WireGuard policy routing unless the kill switch
# is on (wireguard.sh failopen decides; with nobody left to follow network changes, a tunnel
# pinned to the old network would cut the internet).
fail_open() {
    ipt stop
    _wg_sh="$(script_path wireguard.sh)"
    [ -n "$_wg_sh" ] && run_bounded 90 sh "$_wg_sh" failopen
    return 0
}

# A teardown that could not finish (xtables lock busy) is repeated on every tick while no daemon
# runs, also after giving up on respawns: a redirect to a dead daemon means no DNS for the phone.
dirty_logged=0
retry_dirty_failopen() {
    [ -e "$IPT_DIRTY" ] || [ -e "$WG_DIRTY" ] || { dirty_logged=0; return 0; }
    if [ "$dirty_logged" -eq 0 ]; then
        log "rules not fully removed yet (xtables lock busy): retrying the fail-open every tick"
        dirty_logged=1
    fi
    fail_open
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

# PID of the running daemon: the tmpfs pid file, else the one on /data, else (empty or failed
# pid write) the process name. Only a plain `ihateadsd` process counts (no `--health` & co.).
daemon_pid() {
    _dp_rec=""
    for _dpf in "$RUN_PID_FILE" "$PID_FILE"; do
        _dp=""
        [ -r "$_dpf" ] && read -r _dp < "$_dpf" 2>/dev/null
        [ -n "$_dp" ] || continue
        [ -n "$_dp_rec" ] || _dp_rec="$_dp"
        daemon_alive "$_dp" && { echo "$_dp"; return 0; }
    done
    for _dp in $(pidof ihateadsd 2>/dev/null); do
        daemon_alive "$_dp" || continue
        pid_cmdline_has "$_dp" "--" && continue
        echo "$_dp"
        return 0
    done
    # Nothing alive: report the recorded pid, or the last one supervised, so the caller sees
    # "died" rather than "stopped on purpose".
    [ -n "$_dp_rec" ] || _dp_rec="$LAST_DAEMON_PID"
    echo "$_dp_rec"
}
LAST_DAEMON_PID=""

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
    # Bounded like every other child: a binary that blocks (frozen cgroup, I/O stall, broken
    # build) must never stop this last-resort watchdog. On a timeout the stamp is cleared, so
    # the next probe asks again.
    if command -v timeout >/dev/null 2>&1; then
        _help="$(timeout 10 "$DAEMON" --help 2>/dev/null </dev/null)"
        _hrc=$?
    else
        _help="$(run_bounded_out 10 "$DAEMON" --help)"
        _hrc=$?
    fi
    case "$_hrc" in
        124|137|143) HEALTH_BIN_STAMP=""; return 0 ;;
    esac
    case "$_help" in *--health*) HEALTH_SUPPORTED=1 ;; esac
    return 0
}

# run_bounded_out <secs> <cmd...>: like run_bounded, but prints the child's stdout (no timeout
# tool on this system). Returns 124 on timeout.
run_bounded_out() {
    _ro_t="$1"
    shift
    _ro_f="${RUN_DIR}/.ihateads_sup_out.$$"
    run_bounded "$_ro_t" sh -c '"$@" > "$0" 2>/dev/null' "$_ro_f" "$@" 2>/dev/null
    _ro_rc=$?
    cat "$_ro_f" 2>/dev/null
    rm -f "$_ro_f" 2>/dev/null
    return "$_ro_rc"
}

# 0 = healthy or unknown, 1 = unresponsive (neither API nor DNS answered)
probe_health() {
    refresh_health_support
    [ "$HEALTH_SUPPORTED" -eq 1 ] || return 0
    if command -v timeout >/dev/null 2>&1; then
        timeout 15 "$DAEMON" --health </dev/null >/dev/null 2>&1
    else
        run_bounded 15 "$DAEMON" --health
    fi
    rc=$?
    # 1 = no answer from API nor DNS; 124/137/143 = the probe itself hung (timeout)
    case "$rc" in
        1|124|137|143) return 1 ;;
    esac
    return 0
}

# After a live update the previous version (.iha_prev, about 11 MB) and post_update are kept so
# service.sh can roll back when the new daemon dies or stops answering. The first good health
# probe at least 2 min after the start (service.sh touches post_update then) ends that: delete
# both, so the copy never stays on disk.
end_update_probation() {
    [ -f "$DATA_DIR/post_update" ] || return 0
    [ -n "$(find "$DATA_DIR/post_update" -maxdepth 0 -mmin +2 2>/dev/null)" ] || return 0
    rm -f "$DATA_DIR/post_update" 2>/dev/null
    rm -rf "$MODDIR/.iha_prev" "$MODDIR/.iha_bad" 2>/dev/null
    log "update confirmed healthy; previous version copy removed"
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
# Put back the kernel network values saved before IHateAds changed them (this boot only).
restore_sysctls() {
    [ -f /dev/.ihateads_sysctl.orig ] || return 0
    while IFS='=' read -r _k _v; do
        case "$_k" in net/ipv4/tcp_*|net/core/netdev_max_backlog|net/core/default_qdisc) ;; *) continue ;; esac
        case "$_k" in *..*|*' '*) continue ;; esac
        [ -n "$_v" ] && [ -f "/proc/sys/$_k" ] && echo "$_v" > "/proc/sys/$_k" 2>/dev/null
    done < /dev/.ihateads_sysctl.orig
    rm -f /dev/.ihateads_sysctl.orig 2>/dev/null
}

deactivate() {
    log "module disabled/removed: stopping daemon, removing rules, CA and CT changes"
    touch "$DEACTIVATED_MARKER" 2>/dev/null
    stop_daemon "$(daemon_pid)"
    rm -f "$PID_FILE" "$BOOT_FILE" "$RUN_PID_FILE" 2>/dev/null
    LAST_DAEMON_PID=""
    ipt stop
    _wg_sh="$(script_path wireguard.sh)"
    [ -n "$_wg_sh" ] && run_bounded 90 sh "$_wg_sh" stop
    if [ -d "$DATA_DIR/cacerts" ] && [ -d "$USER_CACERTS" ]; then
        for cert in "$DATA_DIR"/cacerts/*.0; do
            [ -f "$cert" ] || continue
            rm -f "$USER_CACERTS/${cert##*/}" 2>/dev/null
        done
    fi
    restore_sysctls
    # Only undo what IHateAds set ("false"); a value the system synced stays.
    if command -v device_config >/dev/null 2>&1; then
        for _f in com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled CertificateTransparencyLogList__service_enabled; do
            if [ "$(device_config get network_security "$_f" 2>/dev/null)" = "false" ]; then
                device_config delete network_security "$_f" >/dev/null 2>&1
            fi
        done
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
cache_failopen_scripts
trap 'if [ "$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null)" = "$$" ]; then rm -f "$SUPERVISOR_PID_FILE" 2>/dev/null; fi' EXIT
trap 'exit 0' INT TERM HUP

respawns=0
# Seconds since boot: a clock correction must not freeze or reset the respawn budget.
window_start=$(cut -d. -f1 /proc/uptime 2>/dev/null || date +%s)
ticks=0
health_fails=0
off_seen=0
gone_seen=0
gave_up=0

while true; do
    sleep "$TICK"
    ticks=$((ticks + 1))

    # Module files gone (uninstalled while running, failed update): fail open with the tmpfs
    # copies, then stop supervising. Two ticks in a row, so the instant a zero-reboot update
    # swaps the directories never triggers it.
    if [ ! -f "$MODDIR/service.sh" ] && [ ! -f "$MODDIR/scripts/supervise.sh" ]; then
        gone_seen=$((gone_seen + 1))
        if [ "$gone_seen" -ge 2 ]; then
            log "module files are gone: removing redirect rules (fail open) and exiting"
            fail_open
            # Not verified complete (lock busy): stay and retry on the next tick.
            { [ -e "$IPT_DIRTY" ] || [ -e "$WG_DIRTY" ]; } && continue
            break
        fi
        continue
    fi
    gone_seen=0

    # Disabled / marked for removal (two ticks in a row, so a transient state during an
    # update never triggers it).
    if module_off; then
        off_seen=$((off_seen + 1))
        if [ "$off_seen" -ge 2 ] && [ ! -e "$DEACTIVATED_MARKER" ]; then
            deactivate
        elif [ -e "$DEACTIVATED_MARKER" ]; then
            [ -e "$IPT_DIRTY" ] && ipt stop
            if [ -e "$WG_DIRTY" ]; then
                _wg_sh="$(script_path wireguard.sh)"
                [ -n "$_wg_sh" ] && run_bounded 90 sh "$_wg_sh" stop
            fi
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

    pid="$(daemon_pid)"
    if [ -z "$pid" ]; then
        # No pid file = stopped on purpose (uninstall / user stop) unless the last start
        # failed: then keep retrying within the respawn budget.
        [ -e "$START_FAILED_MARKER" ] || { retry_dirty_failopen; continue; }
    elif daemon_alive "$pid"; then
        LAST_DAEMON_PID="$pid"
        if [ $((ticks % HEALTH_EVERY)) -eq 0 ]; then
            if probe_health; then
                health_fails=0
                end_update_probation
                continue
            fi
            health_fails=$((health_fails + 1))
            # "watchdog_checks" in config.json (Advanced settings), 2..10; anything else = 2.
            _wc="$(grep -o '"watchdog_checks"[[:space:]]*:[[:space:]]*[0-9]*' "$DATA_DIR/config.json" 2>/dev/null | grep -o '[0-9]*$' | head -n 1)"
            case "$_wc" in
                [2-9]|10) HEALTH_FAILS_MAX="$_wc" ;;
                *) HEALTH_FAILS_MAX=2 ;;
            esac
            log "health probe failed (${health_fails}/${HEALTH_FAILS_MAX})"
            [ "$health_fails" -lt "$HEALTH_FAILS_MAX" ] && continue
            # Alive but unresponsive: fail open FIRST, then replace it.
            log "daemon ${pid} unresponsive: removing redirect rules (fail open) and restarting it"
            # A script run the daemon started (iptables.sh start / sync, each in its own
            # process group) must not finish after the fail-open and put the redirects back.
            for _c in $(pgrep -P "$pid" 2>/dev/null); do
                kill -9 -- "-$_c" 2>/dev/null || kill -9 "$_c" 2>/dev/null
            done
            fail_open
            stop_daemon "$pid"
        else
            continue
        fi
    fi
    health_fails=0

    now=$(cut -d. -f1 /proc/uptime 2>/dev/null || date +%s)
    if [ $((now - window_start)) -gt "$RESPAWN_WINDOW" ]; then respawns=0; window_start=$now; gave_up=0; fi
    # Already failed open and out of respawns: nothing to do until the window resets.
    # A teardown that did not finish is still repeated.
    if [ "$gave_up" -eq 1 ] && [ -z "$pid" ]; then
        retry_dirty_failopen
        continue
    fi

    # Daemon died / is wedged / never started: fail open first so the phone keeps internet.
    fail_open
    rm -f "$PID_FILE" "$BOOT_FILE" "$RUN_PID_FILE"
    LAST_DAEMON_PID=""
    if [ "$respawns" -lt "$RESPAWN_MAX" ]; then
        respawns=$((respawns + 1))
        log "respawning daemon (${respawns}/${RESPAWN_MAX})"
        run_bounded 300 env IHATEADS_IMMEDIATE=1 IHATEADS_FROM_SUPERVISOR=1 IHATEADS_RESPAWN=1 sh "$MODDIR/service.sh"
    elif [ "$gave_up" -eq 0 ]; then
        gave_up=1
        # Retry after the window even though there is no pid file any more.
        touch "$START_FAILED_MARKER" 2>/dev/null
        log "daemon keeps failing; giving up until the 10 min window resets (rules removed, internet untouched)"
        set_prop_desc "[🔴 Stopped] Daemon failed, filtering off (fail open, internet OK). Retrying in 10 min | Ultra-lightweight Rust AdBlocker with WebUI"
    fi
done
# Only reached when the module files are gone: the tmpfs copies are not needed any more.
rm -rf "$FAILOPEN_DIR" 2>/dev/null
if [ "$(cat "$SUPERVISOR_PID_FILE" 2>/dev/null)" = "$$" ]; then
    rm -f "$SUPERVISOR_PID_FILE" 2>/dev/null
fi
exit 0
