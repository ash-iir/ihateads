#!/bin/sh
# Off-device checks for the supervisor's fail-open path:
#  - the tmpfs copies of iptables.sh / wireguard.sh are used once the module files are gone;
#  - fail open removes the redirect rules AND runs `wireguard.sh failopen`;
#  - the supervisor removes the rules before it exits because the module files are gone;
#  - `wireguard.sh failopen` keeps the tunnel routing with the kill switch on, removes it off;
#  - the daemon pid is found with an empty / failed pid file (tmpfs file, then process name),
#    `ihateadsd --health` & co. never count, and a supervised daemon that died is not taken
#    for "stopped on purpose".
# Tools are stubbed; nothing on the host changes. Run: sh tests/sh/failopen.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_fo_test.$$")"
mkdir -p "$T/stub" "$T/data" "$T/run"
PIDS=""
trap 'kill $PIDS 2>/dev/null; rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
export T

# A module dir whose iptables.sh / wireguard.sh only log how they were called.
mkmod() {
    rm -rf "$T/mod"
    mkdir -p "$T/mod/scripts" "$T/mod/bin"
    cp "$ROOT/module/scripts/supervise.sh" "$T/mod/scripts/supervise.sh"
    printf '#!/bin/sh\n' > "$T/mod/service.sh"
    for s in iptables wireguard; do
        printf '#!/bin/sh\necho "%s $* from ${0%%/*}" >> "$T/calls"\n' "$s" > "$T/mod/scripts/$s.sh"
    done
}
# pidof: prints $T/pidof (the test's fake daemon pids).
printf '#!/bin/sh\ncat "$T/pidof" 2>/dev/null\n' > "$T/stub/pidof"
chmod 0755 "$T/stub/pidof"
export PATH="$T/stub:$PATH"

SUP="$ROOT/module/scripts/supervise.sh"
log() { :; }
for fn in pid_cmdline_has run_bounded cache_failopen_scripts script_path ipt fail_open daemon_alive daemon_pid; do
    eval "$(sed -n "/^${fn}() {/,/^}/p" "$SUP")"
done

# --- tmpfs copies ---------------------------------------------------------------------------
mkmod
MODDIR="$T/mod"; RUN_DIR="$T/run"; FAILOPEN_DIR="$T/run/ihateads"
DATA_DIR="$T/data"; PID_FILE="$T/data/ihateadsd.pid"; RUN_PID_FILE="$T/run/.ihateads_daemon.pid"
cache_failopen_scripts
check "copies made on tmpfs" "$(ls "$FAILOPEN_DIR" | tr '\n' ' ')" "iptables.sh wireguard.sh "
: > "$T/calls"
fail_open
check "fail open with module files: module scripts" "$(cat "$T/calls" | tr '\n' ';')" \
    "iptables stop from $T/mod/scripts;wireguard failopen from $T/mod/scripts;"
rm -rf "$T/mod/scripts"
: > "$T/calls"
fail_open
check "fail open without module files: tmpfs copies" "$(cat "$T/calls" | tr '\n' ';')" \
    "iptables stop from $FAILOPEN_DIR;wireguard failopen from $FAILOPEN_DIR;"

# --- daemon pid ----------------------------------------------------------------------------
sh -c 'sleep 60' ihateadsd & D1=$!
sh -c 'sleep 60' ihateadsd --health & D2=$!
sleep 60 & OTHER=$!
PIDS="$D1 $D2 $OTHER"
sleep 0.2
: > "$PID_FILE"; rm -f "$RUN_PID_FILE"; : > "$T/pidof"
LAST_DAEMON_PID=""
check "no pid file, no daemon: empty" "$(daemon_pid)" ""
echo "$D1" > "$RUN_PID_FILE"
check "tmpfs pid file" "$(daemon_pid)" "$D1"
rm -f "$RUN_PID_FILE"; echo "$D1" > "$PID_FILE"
check "legacy pid file" "$(daemon_pid)" "$D1"
: > "$PID_FILE"; echo "$D2 $D1" > "$T/pidof"
check "empty pid file: found by name, --health skipped" "$(daemon_pid)" "$D1"
echo "$OTHER" > "$PID_FILE"; echo "" > "$T/pidof"
check "pid of another process: reported (not alive), so the caller sees it died" "$(daemon_pid)" "$OTHER"
: > "$PID_FILE"; LAST_DAEMON_PID="$OTHER"
check "daemon found by name earlier, now gone: last pid reported" "$(daemon_pid)" "$OTHER"

# --- supervisor exits through fail open when the module files are gone -----------------------
mkmod
: > "$T/calls"; : > "$T/pidof"; : > "$PID_FILE"; rm -f "$RUN_PID_FILE"
IHATEADS_RUN_DIR="$T/run" IHATEADS_DATA_DIR="$T/data" IHATEADS_SUP_TICK=1 \
    sh "$T/mod/scripts/supervise.sh" </dev/null >/dev/null 2>&1 &
SP=$!; PIDS="$PIDS $SP"
sleep 1.5
check "supervisor cached the scripts" "$(ls "$T/run/ihateads" 2>/dev/null | tr '\n' ' ')" "iptables.sh wireguard.sh "
rm -rf "$T/mod"
i=0
while [ "$i" -lt 20 ] && kill -0 "$SP" 2>/dev/null; do sleep 0.5; i=$((i + 1)); done
check "supervisor exited" "$(kill -0 "$SP" 2>/dev/null && echo running || echo exited)" "exited"
check "supervisor removed the rules before exiting" "$(cat "$T/calls" | tr '\n' ';')" \
    "iptables stop from $T/run/ihateads;wireguard failopen from $T/run/ihateads;"
check "tmpfs copies removed on exit" "$([ -e "$T/run/ihateads" ] && echo left || echo gone)" "gone"

# --- wireguard.sh failopen: kill switch decides -------------------------------------------------
wgfo() {
    IHATEADS_WG_LIB=1 IHATEADS_DATA_DIR="$T/data" sh -c '
        . "$1"
        stop_wg() { echo stopped; }
        wg_rules_present() { return 0; }
        failopen_wg' _ "$ROOT/module/scripts/wireguard.sh" 2>/dev/null
}
for tool in iptables ip6tables ip; do printf '#!/bin/sh\nexit 1\n' > "$T/stub/$tool"; chmod 0755 "$T/stub/$tool"; done
printf '%s' '{"enabled":true,"proxy":{"vpn_mode":"exclude","kill_switch":false}}' > "$T/data/config.json"
check "kill switch off: tunnel routing removed" "$(wgfo)" "stopped"
printf '%s' '{"enabled":true,"proxy":{"vpn_mode":"exclude","kill_switch":true}}' > "$T/data/config.json"
check "kill switch on: tunnel routing kept" "$(wgfo | grep -c stopped)" "0"
rm -f "$T/data/config.json"
check "no config: tunnel routing removed" "$(wgfo)" "stopped"

[ "$FAILED" -eq 0 ] && echo "all fail-open checks passed"
exit "$FAILED"
