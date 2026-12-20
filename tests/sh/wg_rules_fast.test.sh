#!/bin/sh
# Off-device checks for `wireguard.sh rules` (v1.0.129), the in-place refresh the API runs after a
# routing change (Exclude / Include, include list, route_dns / route_https, kill switch):
#  - the one-pass config read gives exactly what the per-key reads give;
#  - rules_fast hands iptables-restore the same rules apply_firewall_rules generates (bodies
#    only, every chain declared so it is replaced atomically, no hook lines), and only when the
#    hooked chains are the wanted ones (kill switch / IPv6 block chain switched -> classic rebuild);
#  - the kill switch keeps the name that is hooked now;
#  - policy rules are rebuilt only when their inputs changed.
# All tools are stubbed; nothing on the host changes. Run: sh tests/sh/wg_rules_fast.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WG="$ROOT/module/scripts/wireguard.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_wgf_test.$$")"
mkdir -p "$T/stub" "$T/data"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}

# iptables / ip6tables: reads succeed (has_ip6_nat etc.), everything else fails.
for tool in iptables ip6tables; do
    cat > "$T/stub/$tool" <<'EOS'
#!/bin/sh
case " $* " in *" -L "*) exit 0 ;; esac
exit 1
EOS
done
# *-save print the "live" tables of the test; *-restore record their input (RS_FAIL=1 fails).
printf '#!/bin/sh\ncat "$T/live4" 2>/dev/null\n' > "$T/stub/iptables-save"
printf '#!/bin/sh\ncat "$T/live6" 2>/dev/null\n' > "$T/stub/ip6tables-save"
printf '#!/bin/sh\ncat > "$T/r4"\nexit ${RS_FAIL:-0}\n' > "$T/stub/iptables-restore"
printf '#!/bin/sh\ncat > "$T/r6"\nexit ${RS_FAIL:-0}\n' > "$T/stub/ip6tables-restore"
# ip: "rule show" prints $T/iprules, "rule add" is logged, "rule del" finds nothing.
cat > "$T/stub/ip" <<'EOS'
#!/bin/sh
[ "$1" = "-6" ] && shift
case "$1 $2" in
    "rule show") cat "$T/iprules" 2>/dev/null; exit 0 ;;
    "rule add") echo "add $*" >> "$T/iplog"; exit 0 ;;
    "rule del") exit 1 ;;
esac
exit 0
EOS
chmod 0755 "$T/stub/"*
export PATH="$T/stub:$PATH" T

cfg() { # cfg <mode> <kill_switch> [route_dns] [route_https] [vpn_exclude_uids]
    printf '{"enabled":true,"excluded_uids":[10300, 10301],"userscripts":[{"id":"x","code":"\\"vpn_mode\\":\\"include\\",\\"excluded_uids\\":[1]"}],"tuning":{"wg_mtu":1380},"proxy":{"enabled":true,"protocol":"wireguard","route_dns":%s,"route_https":%s,"kill_switch":%s,"vpn_mode":"%s","vpn_include_uids":[10189,10190],"vpn_exclude_uids":[%s]}}' \
        "${3:-true}" "${4:-true}" "$2" "$1" "${5:-}" > "$T/data/config.json"
}

# lib <shell code>: run with wireguard.sh sourced as a library (one Android user)
lib() {
    IHATEADS_WG_LIB=1 IHATEADS_DATA_DIR="$T/data" IHATEADS_WG_POLICY_SIG="$T/sig" IHATEADS_WG_TMP="$T" IHATEADS_WG_DEBUG=1 sh -c '
        . "$1"; shift
        list_user_ids_scan() { echo 0; }
        eval "$1"' sh "$WG" "$1" 2>>"$T/err"
}

# 1) one-pass read == per-key reads (also: a userscript containing the keys never shadows them)
for mode in exclude include; do
    for ks in true false; do
        cfg "$mode" "$ks" false true
        slow="$(lib 'for f in json_get_route_https json_get_route_dns json_get_kill_switch json_get_vpn_mode json_get_wg_mtu json_get_block_ipv6_on_v4_vpn json_get_excluded_uids json_get_vpn_include_uids json_get_wg_excluded_uids; do printf "%s|" "$($f)"; done')"
        fast="$(lib 'load_json_cache; [ "$JC_LOADED" = 1 ] || echo NOTLOADED; for f in json_get_route_https json_get_route_dns json_get_kill_switch json_get_vpn_mode json_get_wg_mtu json_get_block_ipv6_on_v4_vpn json_get_excluded_uids json_get_vpn_include_uids json_get_wg_excluded_uids; do printf "%s|" "$($f)"; done')"
        check "config read $mode ks=$ks: one pass == per key" "$fast" "$slow"
    done
done
cfg include false
check "config read: values" "$(lib 'load_json_cache; echo "$(json_get_vpn_mode) $(json_get_excluded_uids)| $(json_get_vpn_include_uids)| $(json_get_wg_mtu)"')" "include 10300 10301 | 10189 10190 | 1380"
# VPN-only exclude list (v1.0.130): joins the Bypass list for tunnel routing in Exclude mode only
cfg include false true true 10400
check "wg excluded (include mode): Bypass only" "$(lib 'load_json_cache; json_get_wg_excluded_uids')" "10300 10301 "
cfg exclude false true true 10400
check "wg excluded (exclude mode): Bypass + VPN-only list" "$(lib 'load_json_cache; json_get_wg_excluded_uids')" "10300 10301 10400 "
check "wg excluded (exclude mode, per-key read)" "$(lib 'json_get_wg_excluded_uids')" "10300 10301 10400 "
cfg exclude false

LIVE4_BASE='*mangle
:OUTPUT ACCEPT [0:0]
-A OUTPUT -j IHATEADS_WG
-A POSTROUTING -j IHATEADS_WG_MSS
-A IHATEADS_WG -j MARK --set-xmark 0x35e00000/0xffffffff
COMMIT
*nat
-A POSTROUTING -j IHATEADS_WG_NAT
COMMIT'
LIVE6_V4ONLY='*filter
-A OUTPUT -j IHATEADS_WG6_BLK
-A OUTPUT -j some_other_chain
COMMIT'

fast() { # fast <has_v4> <has_v6>: run rules_fast, print its exit code
    rm -f "$T/r4" "$T/r6"
    lib "load_json_cache; rules_fast $1 $2 203.0.113.7; echo \$?"
}

# 2) exclude, hooks as wanted: in-place restore
cfg exclude false
printf '%s\n' "$LIVE4_BASE" > "$T/live4"; printf '%s\n' "$LIVE6_V4ONLY" > "$T/live6"
check "exclude: in place" "$(fast 1 0)" "0"
check "exclude: v4 chains declared (replaced atomically)" "$(grep -c '^:IHATEADS_WG\(_MSS\|_NAT\)\? - \[0:0\]$' "$T/r4")" "3"
check "exclude: catch-all mark" "$(grep -c '^-A IHATEADS_WG -j MARK --set-mark 0x35e00000$' "$T/r4")" "1"
check "exclude: excluded apps return first" "$(grep -c '^-A IHATEADS_WG -m owner --uid-owner 1030[01] -j RETURN$' "$T/r4")" "2"
check "exclude: no hook lines in the restore" "$(grep -c '^-A \(OUTPUT\|POSTROUTING\)\|^-I ' "$T/r4" "$T/r6" | awk -F: '{s+=$2} END {print s}')" "0"
check "exclude: each table committed" "$(grep -c '^COMMIT$' "$T/r4") $(grep -c '^\*' "$T/r4")" "2 2"
check "exclude: v6 block chain replaced" "$(grep -c '^:IHATEADS_WG6_BLK - \[0:0\]$' "$T/r6") $(tail -2 "$T/r6" | head -1)" "1 -A IHATEADS_WG6_BLK -j REJECT"
# same rules as the classic path (order kept)
classic="$(lib 'rec() { case " $* " in *" -D "*|*" -C "*) return 1 ;; *" -A IHATEADS_WG "*) shift 2; echo "$*" ;; esac; return 0; }; ipt4() { rec "$@"; }; ipt6() { return 1; }; load_json_cache; apply_firewall_rules 1 0 203.0.113.7')"
check "exclude: same IHATEADS_WG rules as the classic rebuild" "$(grep '^-A IHATEADS_WG ' "$T/r4")" "$classic"

# 3) include: included apps + daemon tail, no catch-all
cfg include false
check "include: in place" "$(fast 1 0)" "0"
check "include: included apps marked" "$(grep -c '^-A IHATEADS_WG -m owner --uid-owner 10\(189\|190\) -j MARK --set-mark 0x35e00000$' "$T/r4")" "2"
check "include: daemon tail" "$(grep -c '^-A IHATEADS_WG -m owner --gid-owner 19999 -j MARK --set-mark 0x35e00000$' "$T/r4")" "1"
check "include: no catch-all" "$(grep -c '^-A IHATEADS_WG -j MARK' "$T/r4")" "0"
check "include: other apps' IPv6 untouched (no blanket reject)" "$(grep -c '^-A IHATEADS_WG6_BLK -j REJECT$' "$T/r6")" "0"

# 4) the hooks differ -> nothing restored, caller rebuilds
cfg exclude true
check "kill switch wanted but not hooked: classic rebuild" "$(fast 1 0)" "1"
check "kill switch wanted but not hooked: nothing restored" "$([ -e "$T/r4" ] || [ -e "$T/r6" ] && echo restored || echo none)" "none"
cfg exclude false
printf '%s\n-A OUTPUT -j IHATEADS_WG_KS\n' "$LIVE4_BASE" | sed 's/^COMMIT$//' > "$T/live4"
check "kill switch hooked but not wanted: classic rebuild" "$(fast 1 0)" "1"
printf '%s\n' "$LIVE4_BASE" > "$T/live4"
check "dual-stack tunnel while a v4-only block chain is hooked: classic rebuild" "$(fast 1 1)" "1"
printf '%s\n-A OUTPUT -j IHATEADS_WG\n' "$LIVE4_BASE" > "$T/live4"
check "duplicate hook: classic rebuild" "$(fast 1 0)" "1"

# 5) kill switch keeps the hooked name (KS2)
cfg exclude true
printf '%s\n*filter\n-A OUTPUT -j IHATEADS_WG_KS2\nCOMMIT\n' "$LIVE4_BASE" > "$T/live4"
printf '*filter\n-A OUTPUT -j IHATEADS_WG_KS2\n-A OUTPUT -j IHATEADS_WG6_BLK\nCOMMIT\n' > "$T/live6"
check "KS2 hooked: in place" "$(fast 1 0)" "0"
check "KS2 hooked: restore fills KS2" "$(grep -c '^:IHATEADS_WG_KS2 - \[0:0\]$' "$T/r4") $(grep -c 'IHATEADS_WG_KS\( \|$\)' "$T/r4")" "1 0"
check "KS2 hooked: v6 too" "$(grep -c '^-A IHATEADS_WG_KS2 -j REJECT$' "$T/r6")" "1"

# 6) a failing restore -> classic rebuild
cfg exclude false
printf '%s\n' "$LIVE4_BASE" > "$T/live4"; printf '%s\n' "$LIVE6_V4ONLY" > "$T/live6"
check "restore fails: classic rebuild" "$(RS_FAIL=1 fast 1 0)" "1"

# 7) policy rules only when their inputs change
rm -f "$T/sig" "$T/iplog"
printf '9997:\tfrom all fwmark 0x35c00000 lookup wlan0\n9998:\tfrom all fwmark 0x35e00000 lookup 198\n' > "$T/iprules"
lib 'load_json_cache; apply_policy_rules_if_changed 1 0 203.0.113.7'
check "policy: first run builds (v4 + v6)" "$(grep -c 'uidrange 1030[01]-1030[01]' "$T/iplog")" "4"
rm -f "$T/iplog"
cfg include false
lib 'load_json_cache; apply_policy_rules_if_changed 1 0 203.0.113.7'
check "policy: mode switch keeps them" "$([ -e "$T/iplog" ] && echo rebuilt || echo kept)" "kept"
sed -i 's/\[10300, 10301\]/[10300]/' "$T/data/config.json"
lib 'load_json_cache; apply_policy_rules_if_changed 1 0 203.0.113.7'
check "policy: excluded list change rebuilds" "$(grep -c 'uidrange' "$T/iplog")" "2"
rm -f "$T/iplog"; : > "$T/iprules"
lib 'load_json_cache; apply_policy_rules_if_changed 1 0 203.0.113.7'
check "policy: rules gone (netd flush) rebuilds" "$([ -s "$T/iplog" ] && echo rebuilt || echo kept)" "rebuilt"

[ "$FAILED" -ne 0 ] && cat "$T/err"
# 8) after `up` / `reload-exclude` (apply_policy_rules) the first `rules` keeps the policy rules
rm -f "$T/sig" "$T/iplog"
printf '9997:\tfrom all fwmark 0x35c00000 lookup wlan0\n9998:\tfrom all fwmark 0x35e00000 lookup 198\n' > "$T/iprules"
lib 'load_json_cache; apply_policy_rules 1 0 203.0.113.7'
rm -f "$T/iplog"
cfg exclude false
sed -i 's/\[10300, 10301\]/[10300]/' "$T/data/config.json"
lib 'load_json_cache; apply_policy_rules_if_changed 1 0 203.0.113.7'
check "policy: first refresh after up keeps them" "$([ -e "$T/iplog" ] && echo rebuilt || echo kept)" "kept"

if [ "$FAILED" -ne 0 ]; then
    echo "$FAILED check(s) failed"
    exit 1
fi
echo "all WireGuard in-place refresh checks passed"
