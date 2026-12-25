#!/bin/sh
# Off-device tests for v1.0.123 hang hardening: supervise.sh run_bounded (deadline + whole
# process-group kill) and the iptables.sh / wireguard.sh lock (owner pid, no busy spin,
# release only our own lock).
set -u
cd "$(dirname "$0")/../.." || exit 1
fail=0
ok() { echo "ok - $1"; }
bad() { echo "FAIL - $1"; fail=1; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT

# --- run_bounded -----------------------------------------------------------------------
log() { :; }
eval "$(sed -n '/^run_bounded() {/,/^}/p' module/scripts/supervise.sh)"

run_bounded 10 sh -c 'exit 7'; rc=$?
[ "$rc" -eq 7 ] && ok "run_bounded keeps the child's exit code" || bad "exit code $rc (want 7)"

s=$(date +%s)
run_bounded 10 sh -c 'sleep 1'; rc=$?
e=$(( $(date +%s) - s ))
[ "$rc" -eq 0 ] && [ "$e" -le 3 ] && ok "normal child returns promptly (${e}s)" || bad "normal child rc=$rc took ${e}s"

s=$(date +%s)
run_bounded 2 sh -c "sh -c 'echo \$\$ > $T/gc; exec sleep 60' & wait"; rc=$?
e=$(( $(date +%s) - s ))
[ "$rc" -eq 124 ] && ok "hung child times out with 124" || bad "hung child rc=$rc"
[ "$e" -le 5 ] && ok "timeout honoured (${e}s)" || bad "timeout took ${e}s"
sleep 0.3
gc="$(cat "$T/gc" 2>/dev/null)"
if [ -n "$gc" ] && kill -0 "$gc" 2>/dev/null && ! grep -q ') Z ' "/proc/$gc/stat" 2>/dev/null; then
    bad "grandchild $gc survived the group kill"; kill -9 "$gc" 2>/dev/null
else
    ok "grandchild killed with the group"
fi

# --- lock ------------------------------------------------------------------------------
eval "$(sed -n '/^pid_cmdline_has() {/,/^}/p' module/scripts/iptables.sh)"
for spec in "module/scripts/iptables.sh acquire_lock LOCK_DIR lock_ iptables" "module/scripts/wireguard.sh wg_acquire_lock WG_LOCK_DIR wg_lock_ wireguard"; do
    set -- $spec; f="$1"; fn="$2"; var="$3"; hp="$4"; word="$5"
    eval "$(sed -n "/^${fn}() {/,/^}/p" "$f")"
    eval "$(sed -n "/^${fn}_release() {/,/^}/p" "$f")"
    eval "$(sed -n "/^${hp}owner_alive() {/,/^}/p" "$f")"
    eval "$(sed -n "/^${hp}older_than() {/,/^}/p" "$f")"
    eval "$var=\"$T/$fn.lock\""
    L="$T/$fn.lock"

    # dead owner -> broken at once
    mkdir "$L"; echo 999999 > "$L.pid"
    s=$(date +%s)
    ( $fn && [ "$(cat "$L.pid")" = "$(sh -c 'echo $PPID')" ] || [ -s "$L.pid" ] ); rc=$?
    e=$(( $(date +%s) - s ))
    [ "$rc" -eq 0 ] && [ "$e" -le 2 ] && ok "$fn breaks a dead owner's lock at once" || bad "$fn dead owner rc=$rc ${e}s"
    [ -d "$L" ] && bad "$fn subshell exit left its lock" || ok "$fn releases its lock on exit"

    # release never removes someone else's lock (a live owner running the script)
    sh -c 'sleep 30' "$word-owner" & owner=$!
    mkdir -p "$L"; echo "$owner" > "$L.pid"
    ( $fn >/dev/null 2>&1 ) &
    # the subshell waits on the live lock; let it give up quickly by stubbing nothing: kill it
    sleep 0.6; kill $! 2>/dev/null; wait $! 2>/dev/null
    [ -d "$L" ] && [ "$(cat "$L.pid")" = "$owner" ] && ok "$fn waiter never removes a live owner's lock" || bad "$fn waiter removed the owner's lock"

    # a live owner's lock is kept past 60 s (slow start / reload) ...
    touch -d '90 seconds ago' "$L" 2>/dev/null
    ( $fn >/dev/null 2>&1 ) &
    sleep 0.6; kill $! 2>/dev/null; wait $! 2>/dev/null
    [ -d "$L" ] && [ "$(cat "$L.pid")" = "$owner" ] && ok "$fn keeps a live owner's 90 s old lock" || bad "$fn broke a live owner's 90 s old lock"
    # ... and broken after 120 s (that run has been killed by its caller's deadline)
    touch -d '3 minutes ago' "$L" 2>/dev/null
    ( $fn ); rc=$?
    [ "$rc" -eq 0 ] && [ ! -d "$L" ] && ok "$fn breaks a lock older than 120 s" || bad "$fn did not break a 3 min old lock rc=$rc"
    # a reused pid (alive, but not this script) counts as a dead owner
    sleep 30 & other=$!
    mkdir -p "$L"; echo "$other" > "$L.pid"
    ( $fn ); rc=$?
    [ "$rc" -eq 0 ] && [ ! -d "$L" ] && ok "$fn breaks a lock whose pid now belongs to another process" || bad "$fn reused pid rc=$rc"
    kill "$owner" "$other" 2>/dev/null; wait "$owner" "$other" 2>/dev/null
    rm -f "$L.pid"; rmdir "$L" 2>/dev/null

    # an old lock that cannot be removed must not busy-spin: with sleep stubbed it still ends
    mkdir -p "$L/keep"; touch -d '10 minutes ago' "$L" 2>/dev/null || touch -t 200001010000 "$L"
    ( sleep() { :; }; $fn ); rc=$?
    [ "$rc" -eq 1 ] && ok "$fn gives up on an unremovable lock (no spin)" || bad "$fn unremovable lock rc=$rc"
    rm -rf "$L" "$L.pid"
done

[ "$fail" -eq 0 ] && echo "all bounded/lock shell checks passed"
exit "$fail"
