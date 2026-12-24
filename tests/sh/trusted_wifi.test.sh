#!/bin/sh
# Off-device check: iptables.sh leaves out exactly the parts Trusted Wi-Fi pauses.
# Run: sh tests/sh/trusted_wifi.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IPT="$ROOT/module/scripts/iptables.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_tw_test.$$")"
mkdir -p "$T/data" "$T/run"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
printf '%s' '{"enabled": true, "https_mitm_enabled": true, "system_ca_trust": true,
 "https_uids": [10189], "firewall_rules": [{"uid": 10300, "block_wifi": true, "block_mobile": false}]}' > "$T/data/config.json"
run() {
    IHATEADS_IPT_LIB=1 IHATEADS_DATA_DIR="$T/data" IHATEADS_RUN_DIR="$T/run" IHATEADS_TRUSTED_FLAG="$T/flag" sh -c '
        . "$1"
        expand_uids_all_users() { echo "$1"; }
        ca_in_trust_store() { return 0; }
        collect_daemon_sockets() { DAEMON_ALIVE=1; }
        listener_up() { return 0; }
        private_dns_mode() { echo off; }
        private_dns_server_ips() { :; }
        get_active_net_type() { echo wifi; }
        list_user_ids() { echo 0; }
        api_trusted_uids() { :; }
        api_grant_uids() { :; }
        load_config
        compute_desired
        echo "dns=$W_DNS4_UDP$W_DNS6_UDP dot=$W_DOT http=$W_HTTP4 fw=$W_FW"' _ "$IPT"
}
rm -f "$T/flag"
check "no flag: everything on" "$(run)" "dns=11 dot=1 http=1 fw=1"
printf 'dns https\n' > "$T/flag"
check "dns + https paused" "$(run)" "dns=00 dot=0 http=0 fw=1"
printf 'fw\n' > "$T/flag"
check "only firewall paused" "$(run)" "dns=11 dot=1 http=1 fw=0"
printf 'dns; rm -rf /\n' > "$T/flag"
check "junk in flag is ignored safely" "$(run)" "dns=00 dot=0 http=1 fw=1"
[ "$FAILED" -eq 0 ] && echo "all ok" || { echo "$FAILED failed"; exit 1; }
