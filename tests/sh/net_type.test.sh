#!/bin/sh
# Off-device checks for iptables.sh net_type_of (Wi-Fi / mobile detection by interface or
# table name, incl. clat "v4-" interfaces and Unisoc names). Run: sh tests/sh/net_type.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_nt_test.$$")"
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
sed -n '/^net_type_of() {/,/^}/p' "$ROOT/module/scripts/iptables.sh" > "$T/f.sh"
. "$T/f.sh"
check "wlan0" "$(net_type_of wlan0)" "wifi"
check "v4-wlan0 (clat)" "$(net_type_of v4-wlan0)" "wifi"
check "rmnet_data3" "$(net_type_of rmnet_data3)" "mobile"
check "v4-rmnet_data0 (464xlat)" "$(net_type_of v4-rmnet_data0)" "mobile"
check "ccmni1" "$(net_type_of ccmni1)" "mobile"
check "seth_lte0 (Unisoc)" "$(net_type_of seth_lte0)" "mobile"
check "v4-sipa_eth0 (Unisoc clat)" "$(net_type_of v4-sipa_eth0)" "mobile"
check "eth0" "$(net_type_of eth0)" "unknown"
check "empty" "$(net_type_of '')" "unknown"
[ "$FAILED" -eq 0 ] && echo "all net type tests passed"
exit "$FAILED"
