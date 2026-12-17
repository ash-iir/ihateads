#!/bin/sh
# Off-device test for pid_cmdline_has (v1.0.122): process checks must never pipe
# /proc/<pid>/cmdline through `tr` (toybox tr spins at 100% CPU on read() == -1 when
# the pid exits after the file was opened) and must stop at once on a dead pid.
set -u
cd "$(dirname "$0")/../.." || exit 1
fail=0
ok() { echo "ok - $1"; }
bad() { echo "FAIL - $1"; fail=1; }

for f in module/*.sh module/scripts/*.sh; do
    # v1.0.123: toybox tr loops forever on a read error, so it may only read a pipe
    if grep -v '^[[:space:]]*#' "$f" | grep -Eq "(^|[^a-z_])tr[[:space:]][^|]*<[[:space:]]*[\"\$/]"; then
        bad "$f feeds a file straight into tr (use: cat file | tr ...)"
    else
        ok "$f has no tr reading a file"
    fi
done
for f in module/scripts/iptables.sh module/scripts/supervise.sh module/service.sh module/uninstall.sh; do
    grep -q '^pid_cmdline_has() {' "$f" && ok "$f defines pid_cmdline_has" || bad "$f lacks pid_cmdline_has"
done

eval "$(sed -n '/^pid_cmdline_has() {/,/^}/p' module/scripts/supervise.sh)"
# busybox ash (KernelSU/Magisk standalone mode) runs a bare `sleep` as an in-process applet,
# so its /proc cmdline stays "busybox sh <script>". Use a real binary when there is one.
SLEEP=sleep; [ -x /system/bin/sleep ] && SLEEP=/system/bin/sleep
"$SLEEP" 30 & SP=$!
sleep 0.2
pid_cmdline_has "$SP" sleep && ok "live pid matches its argv" || bad "live pid did not match"
pid_cmdline_has "$SP" 30 && ok "match in a later argv entry" || bad "later argv entry not matched"
pid_cmdline_has "$SP" ihateadsd && bad "wrong name matched" || ok "other name does not match"
kill "$SP" 2>/dev/null; wait "$SP" 2>/dev/null
pid_cmdline_has "$SP" sleep && bad "dead pid matched" || ok "dead pid does not match"
pid_cmdline_has "" sleep && bad "empty pid matched" || ok "empty pid rejected"
pid_cmdline_has "12x" sleep && bad "non-numeric pid matched" || ok "non-numeric pid rejected"

[ "$fail" -eq 0 ] && echo "all pid cmdline checks passed"
exit "$fail"
