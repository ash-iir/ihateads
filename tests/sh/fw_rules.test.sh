#!/bin/sh
# Off-device checks for the per-app firewall rules iptables.sh applies right now: schedules
# (days + window, past midnight), roaming-only mobile block, LAN block, and rules that block
# nothing. `date` and `getprop` are stubbed.
# Run: sh tests/sh/fw_rules.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IPT="$ROOT/module/scripts/iptables.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_fw_test.$$")"
mkdir -p "$T/stub" "$T/data" "$T/run"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
# now <dow 1-7> <HH> <MM> [roaming true|false] [epoch]
now() {
    printf '#!/bin/sh\ncase "$1" in +%%u) echo %s ;; +%%H) echo %s ;; +%%M) echo %s ;; +%%s) echo %s ;; *) /bin/date "$@" ;; esac\n' "$1" "$2" "$3" "${5:-1000}" > "$T/stub/date"
    printf '#!/bin/sh\necho %s\n' "${4:-false}" > "$T/stub/getprop"
    chmod 0755 "$T/stub/date" "$T/stub/getprop"
}
rules() {
    PATH="$T/stub:$PATH" IHATEADS_IPT_LIB=1 IHATEADS_DATA_DIR="$T/data" IHATEADS_RUN_DIR="$T/run" sh -c '. "$1"; json_get_firewall_rules' _ "$IPT" | tr '\n' ';'
}
printf '%s' '{"firewall_rules":[
 {"uid":10100,"block_wifi":true,"block_mobile":false},
 {"uid":10200,"block_wifi":false,"block_mobile":false,"block_roaming":true},
 {"uid":10300,"block_wifi":false,"block_mobile":false,"block_lan":true},
 {"uid":10400,"block_wifi":true,"block_mobile":true,"sched_days":31,"sched_start":540,"sched_end":1020},
 {"uid":10500,"block_wifi":true,"block_mobile":false,"sched_days":127,"sched_start":1320,"sched_end":420},
 {"uid":10600,"block_wifi":false,"block_mobile":false}
]}' > "$T/data/config.json"

now 3 10 30 false   # Wednesday 10:30, not roaming
check "weekday office hours" "$(rules)" "10100 true false false;10300 false false true;10400 true true false;"
now 6 10 30 false   # Saturday: weekday schedule off
check "weekend skips weekday schedule" "$(rules)" "10100 true false false;10300 false false true;"
now 6 23 05 true    # Saturday 23:05, roaming: night window on, roaming blocks mobile
check "night window + roaming" "$(rules)" "10100 true false false;10200 false true false;10300 false false true;10500 true false false;"
now 1 06 59 false   # Monday 06:59: night window still on (past midnight)
check "past midnight" "$(rules)" "10100 true false false;10300 false false true;10500 true false false;"
now 1 07 00 false
check "window end is exclusive" "$(rules)" "10100 true false false;10300 false false true;"
now 5 08 05 false   # leading-zero hour and minute
check "leading zeros" "$(rules)" "10100 true false false;10300 false false true;"

# Focus mode: its apps lose Wi-Fi and mobile data inside its window or until `until`.
printf '%s' '{"firewall_rules":[
 {"uid":10100,"block_wifi":true,"block_mobile":false,"block_lan":true}
],"focus_mode":{"uids":[10100,10700,99],"sched_days":31,"sched_start":1320,"sched_end":420,"until":5000}}' > "$T/data/config.json"
now 3 12 00 false 1000      # Wednesday noon, focus-now until 5000 -> on
check "focus now merges with app rule" "$(rules)" "10100 true true true;10700 true true false;"
now 3 12 00 false 6000      # focus-now expired, outside the night window
check "focus off outside window" "$(rules)" "10100 true false true;"
now 3 23 30 false 6000      # Wednesday night window
check "focus schedule window" "$(rules)" "10100 true true true;10700 true true false;"
now 6 23 30 false 6000      # Saturday: weekday-only schedule
check "focus weekend off" "$(rules)" "10100 true false true;"
printf '%s' '{"focus_mode":{"uids":[10800],"sched_days":0,"until":0}}' > "$T/data/config.json"
now 3 12 00 false 1000
check "focus without schedule or until is off" "$(rules)" ""
printf '%s' '{"focus_mode":{"uids":[10800],"until":2000}}' > "$T/data/config.json"
check "focus only, no firewall rules" "$(rules)" "10800 true true false;"

[ "$FAILED" -eq 0 ] && echo "all ok" || { echo "$FAILED failed"; exit 1; }
