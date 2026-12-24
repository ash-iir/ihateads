#!/bin/sh
# Off-device checks for the Advanced settings iptables.sh reads: never-filter IP ranges (split
# v4 / v6), extra HTTPS ports, apps allowed to use QUIC, and the rules the helpers add.
# Run: sh tests/sh/advanced.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IPT="$ROOT/module/scripts/iptables.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_adv_test.$$")"
mkdir -p "$T/data" "$T/run"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
printf '%s' '{"enabled": true,
 "never_filter_ranges": ["10.8.0.0/16", "fd00::/8", "192.168.50.7/32"],
 "https_extra_ports": [8080, 8443],
 "quic_allowed_uids": [10123],
 "gaming_uids": []}' > "$T/data/config.json"
run() {
    IHATEADS_IPT_LIB=1 IHATEADS_DATA_DIR="$T/data" IHATEADS_RUN_DIR="$T/run" sh -c '
        . "$1"
        ipt4() { echo "4 $*"; }
        ipt6() { echo "6 $*"; }
        expand_uids_all_users() { echo "$1"; }
        QUIC_OK_UIDS="$(expand_uids_all_users "$(json_get_uint_array quic_allowed_uids)")"
        EXTRA_PORTS="$(json_get_uint_array https_extra_ports)"
        NEVER_RANGES="$(json_get_cidr_array never_filter_ranges)"
        NEVER_V4="$(for r in $NEVER_RANGES; do case "$r" in *:*) ;; *) printf "%s " "$r" ;; esac; done)"
        NEVER_V6="$(for r in $NEVER_RANGES; do case "$r" in *:*) printf "%s " "$r" ;; esac; done)"
        eval "$2"' _ "$IPT" "$1"
}
check "ranges split v4" "$(run 'echo $NEVER_V4')" "10.8.0.0/16 192.168.50.7/32"
check "ranges split v6" "$(run 'echo $NEVER_V6')" "fd00::/8"
check "extra ports" "$(run 'echo $EXTRA_PORTS')" "8080 8443"
check "v4 never returns" "$(run 'add_never_returns ipt4 nat X' | tr '\n' ';')" "4 -t nat -A X -d 10.8.0.0/16 -j RETURN;4 -t nat -A X -d 192.168.50.7/32 -j RETURN;"
check "v6 never returns" "$(run 'add_never_returns ipt6 filter X' | tr '\n' ';')" "6 -t filter -A X -d fd00::/8 -j RETURN;"
check "quic allowed" "$(run 'add_quic_ok_returns ipt4 filter Q')" "4 -t filter -A Q -p udp --dport 443 -m owner --uid-owner 10123 -j RETURN"
printf '%s' '{"enabled": true}' > "$T/data/config.json"
check "nothing set" "$(run 'echo "[$NEVER_V4][$EXTRA_PORTS][$QUIC_OK_UIDS]"; add_never_returns ipt4 nat X')" "[][][]"
[ "$FAILED" -eq 0 ] && echo "all ok" || { echo "$FAILED failed"; exit 1; }
