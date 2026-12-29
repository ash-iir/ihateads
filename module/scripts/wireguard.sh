#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds Zero-VPN-Slot Root WireGuard routing manager
# Expects ihateadsd to create & configure wg_ihateads via Linux Generic Netlink (fwmark $WG_SELF_MARK)
# BEFORE calling `wireguard.sh up <endpoint_ip>`.
# Includes:
# - Active Android network table detection (pref 9995/9996/9997) so fwmark WG_SELF_MARK outer WG UDP
#   packets never hit Android's `20000: fwmark 0x0/0x10000 lookup local_network` blackhole
# - MASQUERADE SNAT + TCPMSS PMTU clamping + src_valid_mark/rp_filter sysctls
# - IPv6 leak block on IPv4-only tunnels (preserving the TPROXY mark / port 53 IPv6 DNS TPROXY)
# - Per-UID split-tunneling (`excluded_uids`)
# Usage: wireguard.sh {up|reload-exclude|rules|stop|failopen|status|check}

DATA_DIR="${IHATEADS_DATA_DIR:-/data/adb/ihateads}"   # overridable for off-device tests only
CONFIG_FILE="${DATA_DIR}/config.json"
WG_CONF="${DATA_DIR}/wg0.conf"
WG_EP_FILE="${DATA_DIR}/.wg_endpoint_ip"
WG_IF="wg_ihateads"
WG_CHAIN="IHATEADS_WG"
WG_NAT_CHAIN="IHATEADS_WG_NAT"
WG_MSS_CHAIN="IHATEADS_WG_MSS"
WG_V6BLK_CHAIN="IHATEADS_WG6_BLK"
WG_KS_CHAIN="IHATEADS_WG_KS"
WG_TABLE="198"
# Marks live above Android's own socket-mark bits (netId 16 bits + flags = bits 0-20), so an
# app's normal mark (its network's netId, which grows with every reconnect) can never equal
# one of ours. Before v1.0.131 they were 0x1ad-0x1af = netIds 429-431 (review: fwmark clash).
WG_SELF_MARK="0x35c00000"
WG_ROUTE_MARK="0x35e00000"
TPROXY_MARK="0x35a00000"  # IPv6 DNS TPROXY mark of iptables.sh
WG_EXCL_PREF="9995"
WG_EP_PREF="9996"
WG_SELF_PREF="9997"
WG_PREF="9998"
BYPASS_GID="${IHATEADS_BYPASS_GID:-19999}"

# Detect the iptables wait flag from the help text, not from a list command: that one fails
# when netd holds the xtables lock for over 5 s (boot, network switch) and would drop -w for
# the whole run, so every later command would fail at once on contention.
IPT_WAIT=""
if iptables --help 2>&1 | grep -q -- '--wait'; then
    IPT_WAIT="-w 5"
elif iptables -w 5 -L -n >/dev/null 2>&1; then
    IPT_WAIT="-w 5"
fi

# Set when a rule append / insert fails. The kill switch and the IPv6 leak block only get their
# REJECT rules and their hook when every RETURN in front of them went in: a kill switch without
# its loopback or tunnel RETURN would cut all traffic, not just traffic outside the tunnel.
WG_ADD_ERR=0
# Teardown not verified complete (RAM only); the supervisor repeats the fail-open while it exists.
WG_DIRTY="${IHATEADS_RUN_DIR:-/dev}/.ihateads_wg.dirty"

# wg_ipt <iptables|ip6tables> <args...>: exit 4 = the xtables lock was still busy after the -w
# wait; try twice more, 1 s apart. Other errors are final.
wg_ipt() {
    _wi_bin="$1"
    shift
    _wi_n=0
    while :; do
        "$_wi_bin" $IPT_WAIT "$@"
        _wi_rc=$?
        { [ "$_wi_rc" -eq 4 ] && [ "$_wi_n" -lt 2 ]; } || break
        _wi_n=$((_wi_n + 1))
        sleep 1
    done
    if [ "$_wi_rc" -ne 0 ]; then
        case " $* " in *" -A "*|*" -I "*) WG_ADD_ERR=1 ;; esac
    fi
    return "$_wi_rc"
}

# FW_REC (v1.0.129, `rules`): when set to a file, ipt4 / ipt6 record the rules
# apply_firewall_rules generates instead of running them (see fw_rec / rules_fast).
FW_REC=""
ipt4() { if [ -n "$FW_REC" ]; then fw_rec 4 "$@"; else wg_ipt iptables "$@"; fi; }
ipt6() { if [ -n "$FW_REC" ]; then fw_rec 6 "$@"; else wg_ipt ip6tables "$@"; fi; }

# Recording mode: rule appends / inserts go to $FW_REC as "<4|6> <table> <iptables args>",
# reads (-L / -S) run for real, deletes and checks find nothing (so cleanup loops end and the
# kill switch is generated under its first name), create / flush / delete-chain succeed.
fw_rec() {
    _fr_fam="$1"; shift
    _fr_tbl=filter
    [ "$1" = "-t" ] && _fr_tbl="$2"
    case " $* " in
        *" -A "*|*" -I "*) echo "$_fr_fam $_fr_tbl $*" >> "$FW_REC"; return 0 ;;
        *" -L "*|*" -S "*)
            if [ "$_fr_fam" = 4 ]; then iptables $IPT_WAIT "$@"; else ip6tables $IPT_WAIT "$@"; fi
            return ;;
        *" -D "*|*" -C "*) return 1 ;;
    esac
    return 0
}

has_ip6_nat() {
    command -v ip6tables >/dev/null 2>&1 && ipt6 -t nat -L POSTROUTING -n >/dev/null 2>&1
}

has_ip6_filter() {
    command -v ip6tables >/dev/null 2>&1 && ipt6 -t filter -L OUTPUT -n >/dev/null 2>&1
}

check_kernel_wg() {
    if ip link show dev "$WG_IF" >/dev/null 2>&1; then
        return 0
    fi
    if ip link add dev wg_ihateads_chk type wireguard 2>/dev/null; then
        ip link del dev wg_ihateads_chk 2>/dev/null || true
        return 0
    fi
    return 1
}

# Detect Android's active default IPv4 internet routing table (e.g. rmnet_data5, wlan0)
# Avoids Android 14-17's `32000: from all unreachable` trap by inspecting default fwmark 0x0/0xffff rules first.
get_active_net_table() {
    t="$(ip rule show 2>/dev/null | awk '/fwmark 0x0\/0xffff .*lookup / && $NF != "unreachable" && $NF != "local_network" && $NF != "198" { tbl=$NF } END { if (tbl != "") print tbl }')"
    if [ -z "$t" ]; then
        t="$(ip route show table all 2>/dev/null | awk '/^default via .* dev (wlan|rmnet|eth|ccmni)/{for(i=1;i<=NF;i++) if($i=="table" && $(i+1) != "198"){print $(i+1); exit}}')"
    fi
    echo "${t:-main}"
}

get_active_net6_table() {
    t="$(ip -6 rule show 2>/dev/null | awk '/fwmark 0x0\/0xffff .*lookup / && $NF != "unreachable" && $NF != "local_network" && $NF != "197" && $NF != "198" { tbl=$NF } END { if (tbl != "") print tbl }')"
    if [ -z "$t" ]; then
        t="$(ip -6 route show table all 2>/dev/null | awk '/^default via .* dev (wlan|rmnet|eth|ccmni)/{for(i=1;i<=NF;i++) if($i=="table" && $(i+1) != "197" && $(i+1) != "198"){print $(i+1); exit}}')"
    fi
    echo "${t:-main}"
}

wg_conf_get() {
    key="$1"
    [ -f "$WG_CONF" ] || return 0
    awk -v k="$(echo "$key" | tr 'A-Z' 'a-z')" '
    BEGIN { FS="=" }
    /^[[:space:]]*[#;]/ { next }
    /^[[:space:]]*\[/ { next }
    {
        lhs = $1
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", lhs)
        if (tolower(lhs) == k) {
            idx = index($0, "=")
            val = substr($0, idx + 1)
            sub(/[[:space:]]*[#;].*$/, "", val)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
            print val
            exit 0
        }
    }' "$WG_CONF" 2>/dev/null
}

# Strip "userscripts":[...] from single-line JSON so embedded JS/strings cannot shadow top-level keys.
# JSON_CACHE (v1.0.129): the stripped config, read once per run by load_json_cache, so the
# 7+ json_get_* calls of one run share one read (each read was ~60 ms on the phone).
JSON_CACHE=""
JC_LOADED=0
load_json_cache() {
    JSON_CACHE=""
    JC_LOADED=0
    JSON_CACHE="$(json_strip_userscripts)"
    # One pass for every key this script reads (same "last occurrence" rule as json_get_token /
    # json_get_uint_list); the values only ever contain [a-z0-9 ].
    _jc_out="$(printf '%s\n' "$JSON_CACHE" | awk '
    function tok(s, k,   pos, j, at, r, out) {
        k = "\"" k "\""; pos = 1; out = ""
        while ((j = index(substr(s, pos), k)) > 0) {
            at = pos + j - 1 + length(k)
            r = substr(s, at)
            if (match(r, /^[[:space:]]*:[[:space:]]*/)) {
                r = substr(r, RLENGTH + 1)
                if (substr(r, 1, 1) == "\"") {
                    if (match(r, /^"[a-z]*"/)) out = substr(r, 2, RLENGTH - 2)
                } else if (match(r, /^[a-z0-9]+/)) out = substr(r, 1, RLENGTH)
            }
            pos = at
        }
        return out
    }
    function lst(s, k,   pos, j, at, r, e, out) {
        k = "\"" k "\""; pos = 1; out = ""
        while ((j = index(substr(s, pos), k)) > 0) {
            at = pos + j - 1 + length(k)
            r = substr(s, at)
            if (match(r, /^[[:space:]]*:[[:space:]]*\[/)) {
                r = substr(r, RLENGTH + 1)
                e = index(r, "]")
                if (e > 0) out = substr(r, 1, e - 1)
            }
            pos = at
        }
        gsub(/,/, " ", out); gsub(/[^0-9 ]/, "", out)
        return out
    }
    {
        print "T_route_https=" tok($0, "route_https")
        print "T_route_dns=" tok($0, "route_dns")
        print "T_kill_switch=" tok($0, "kill_switch")
        print "T_vpn_mode=" tok($0, "vpn_mode")
        print "T_wg_mtu=" tok($0, "wg_mtu")
        print "T_block_ipv6_on_v4_vpn=" tok($0, "block_ipv6_on_v4_vpn")
        print "L_excluded_uids=" lst($0, "excluded_uids")
        print "L_vpn_include_uids=" lst($0, "vpn_include_uids")
        print "L_vpn_exclude_uids=" lst($0, "vpn_exclude_uids")
        exit
    }')" || return 0
    JC_T_route_https=""; JC_T_route_dns=""; JC_T_kill_switch=""; JC_T_vpn_mode=""
    JC_T_wg_mtu=""; JC_T_block_ipv6_on_v4_vpn=""; JC_L_excluded_uids=""; JC_L_vpn_include_uids=""
    JC_L_vpn_exclude_uids=""
    _jc_n=0
    _jc_ifs="$IFS"
    IFS='
'
    for _jc_line in $_jc_out; do
        case "$_jc_line" in
            T_route_https=*) JC_T_route_https="${_jc_line#*=}" ;;
            T_route_dns=*) JC_T_route_dns="${_jc_line#*=}" ;;
            T_kill_switch=*) JC_T_kill_switch="${_jc_line#*=}" ;;
            T_vpn_mode=*) JC_T_vpn_mode="${_jc_line#*=}" ;;
            T_wg_mtu=*) JC_T_wg_mtu="${_jc_line#*=}" ;;
            T_block_ipv6_on_v4_vpn=*) JC_T_block_ipv6_on_v4_vpn="${_jc_line#*=}" ;;
            L_excluded_uids=*) JC_L_excluded_uids="${_jc_line#*=}" ;;
            L_vpn_include_uids=*) JC_L_vpn_include_uids="${_jc_line#*=}" ;;
            L_vpn_exclude_uids=*) JC_L_vpn_exclude_uids="${_jc_line#*=}" ;;
            *) continue ;;
        esac
        _jc_n=$((_jc_n + 1))
    done
    IFS="$_jc_ifs"
    [ "$_jc_n" -eq 9 ] && JC_LOADED=1
    LU_CACHE="$(list_user_ids_scan)"
    return 0
}

json_strip_userscripts() {
    [ -f "$CONFIG_FILE" ] || return 0
    if [ -n "$JSON_CACHE" ]; then
        printf '%s\n' "$JSON_CACHE"
        return 0
    fi
    cat "$CONFIG_FILE" 2>/dev/null | tr -d '\r\n' | awk '
    {
        s = $0
        if (!match(s, /"userscripts"[[:space:]]*:[[:space:]]*\[/)) {
            print s
            next
        }
        prefix = substr(s, 1, RSTART - 1)
        rest = substr(s, RSTART + RLENGTH)
        depth = 1; in_str = 0; esc = 0; n = length(rest); end_pos = n
        for (i = 1; i <= n; i++) {
            c = substr(rest, i, 1)
            if (in_str) {
                if (esc) esc = 0
                else if (c == "\\") esc = 1
                else if (c == "\"") in_str = 0
            } else {
                if (c == "\"") in_str = 1
                else if (c == "[") depth++
                else if (c == "]") {
                    depth--
                    if (depth == 0) { end_pos = i; break }
                }
            }
        }
        print prefix "\"userscripts\":[]" substr(rest, end_pos + 1)
    }'
}

# Linear config reads (device test 2026-12-12: toybox `sed 's/.*"key"...'` on the one-line
# 15 KB config took 1-10 s per call; this file did 7+ of them per run). Same result as the
# old greedy sed: the LAST "key": value occurrence.
# json_get_token KEY  -> value after the colon: a bare word/number, or a "string" without quotes
json_get_token() {
    if [ "$JC_LOADED" = 1 ]; then
        case "$1" in
            route_https) printf '%s\n' "$JC_T_route_https"; return 0 ;;
            route_dns) printf '%s\n' "$JC_T_route_dns"; return 0 ;;
            kill_switch) printf '%s\n' "$JC_T_kill_switch"; return 0 ;;
            vpn_mode) printf '%s\n' "$JC_T_vpn_mode"; return 0 ;;
            wg_mtu) printf '%s\n' "$JC_T_wg_mtu"; return 0 ;;
            block_ipv6_on_v4_vpn) printf '%s\n' "$JC_T_block_ipv6_on_v4_vpn"; return 0 ;;
        esac
    fi
    json_strip_userscripts | awk -v k="\"$1\"" '
    {
        s = $0; pos = 1; out = ""; found = 0
        while ((j = index(substr(s, pos), k)) > 0) {
            at = pos + j - 1 + length(k)
            r = substr(s, at)
            if (match(r, /^[[:space:]]*:[[:space:]]*/)) {
                r = substr(r, RLENGTH + 1)
                if (substr(r, 1, 1) == "\"") {
                    if (match(r, /^"[a-z]*"/)) { out = substr(r, 2, RLENGTH - 2); found = 1 }
                } else if (match(r, /^[a-z0-9]+/)) { out = substr(r, 1, RLENGTH); found = 1 }
            }
            pos = at
        }
        if (found) print out
    }'
}

# json_get_uint_list KEY -> numbers of the LAST "key": [ ... ] array, space separated
json_get_uint_list() {
    if [ "$JC_LOADED" = 1 ]; then
        case "$1" in
            excluded_uids) printf '%s\n' "$JC_L_excluded_uids"; return 0 ;;
            vpn_include_uids) printf '%s\n' "$JC_L_vpn_include_uids"; return 0 ;;
            vpn_exclude_uids) printf '%s\n' "$JC_L_vpn_exclude_uids"; return 0 ;;
        esac
    fi
    json_strip_userscripts | awk -v k="\"$1\"" '
    {
        s = $0; pos = 1; out = ""; found = 0
        while ((j = index(substr(s, pos), k)) > 0) {
            at = pos + j - 1 + length(k)
            r = substr(s, at)
            if (match(r, /^[[:space:]]*:[[:space:]]*\[/)) {
                r = substr(r, RLENGTH + 1)
                e = index(r, "]")
                if (e > 0) { out = substr(r, 1, e - 1); found = 1 }
            }
            pos = at
        }
        if (found) print out
    }' | tr ',' ' ' | tr -cd '0-9 '
}

LU_CACHE=""
list_user_ids() {
    if [ -n "$LU_CACHE" ]; then
        printf '%s\n' "$LU_CACHE"
        return 0
    fi
    list_user_ids_scan
}

list_user_ids_scan() {
    echo 0
    for d in /data/system/users/[0-9]*; do
        [ -d "$d" ] || continue
        u="${d##*/}"
        case "$u" in ''|*[!0-9]*) continue ;; esac
        [ "$u" = "0" ] && continue
        echo "$u"
    done | head -n 16
}

expand_uids_all_users() {
    _list="$1"
    [ -n "$(echo "$_list" | tr -d ' ')" ] || return 0
    _users="$(list_user_ids)"
    for _uid in $_list; do
        case "$_uid" in ''|*[!0-9]*) continue ;; esac
        _app=$((_uid % 100000))
        if [ "$_app" -lt 10000 ]; then
            echo "$_uid"
            continue
        fi
        for _u in $_users; do
            echo $((_u * 100000 + _app))
        done
    done | sort -un | tr '\n' ' '
}

json_get_excluded_uids() {
    [ -f "$CONFIG_FILE" ] || return 0
    expand_uids_all_users "$(json_get_uint_list excluded_uids)"
}

# Apps that leave outside the tunnel: the Bypass list (no filtering at all) plus, in Exclude
# mode, the VPN-only exclude list (`proxy.vpn_exclude_uids`: still filtered, just no tunnel).
json_get_wg_excluded_uids() {
    [ -f "$CONFIG_FILE" ] || return 0
    _wx="$(json_get_uint_list excluded_uids)"
    if [ "$(json_get_vpn_mode)" != "include" ]; then
        _wx="$_wx $(json_get_uint_list vpn_exclude_uids)"
    fi
    expand_uids_all_users "$_wx"
}

json_get_route_https() {
    [ -f "$CONFIG_FILE" ] || { echo "true"; return 0; }
    val="$(json_get_token route_https | tr -cd 'a-z')"
    echo "${val:-true}"
}

json_get_route_dns() {
    [ -f "$CONFIG_FILE" ] || { echo "true"; return 0; }
    val="$(json_get_token route_dns | tr -cd 'a-z')"
    echo "${val:-true}"
}

json_get_wg_mtu() {
    [ -f "$CONFIG_FILE" ] || { echo "1420"; return 0; }
    val="$(json_get_token wg_mtu | tr -cd '0-9')"
    echo "${val:-1420}"
}

json_get_block_ipv6_on_v4_vpn() {
    [ -f "$CONFIG_FILE" ] || { echo "true"; return 0; }
    val="$(json_get_token block_ipv6_on_v4_vpn | tr -cd 'a-z')"
    echo "${val:-true}"
}

json_get_kill_switch() {
    [ -f "$CONFIG_FILE" ] || { echo "false"; return 0; }
    val="$(json_get_token kill_switch | tr -cd 'a-z')"
    echo "${val:-false}"
}

json_get_vpn_mode() {
    [ -f "$CONFIG_FILE" ] || { echo "exclude"; return 0; }
    val="$(json_get_token vpn_mode | tr -cd 'a-z')"
    echo "${val:-exclude}"
}

json_get_vpn_include_uids() {
    [ -f "$CONFIG_FILE" ] || return 0
    expand_uids_all_users "$(json_get_uint_list vpn_include_uids)"
}

# Apply GID 19999 (ihateadsd) routing policy respecting both route_dns and route_https
apply_daemon_gid_rules() {
    cmd="$1"
    table="$2"
    chain="$3"
    r_dns="$4"
    r_https="$5"

    if [ "$r_dns" = "false" ] && [ "$r_https" = "false" ]; then
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    elif [ "$r_dns" = "false" ]; then
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p udp --dport 53 -j RETURN
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p tcp --dport 53 -j RETURN
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p tcp --dport 853 -j RETURN
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p udp --dport 853 -j RETURN
    elif [ "$r_https" = "false" ] && [ "$table" = "mangle" ]; then
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p udp --dport 53 -j MARK --set-mark "$WG_ROUTE_MARK"
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p tcp --dport 53 -j MARK --set-mark "$WG_ROUTE_MARK"
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p tcp --dport 853 -j MARK --set-mark "$WG_ROUTE_MARK"
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p udp --dport 853 -j MARK --set-mark "$WG_ROUTE_MARK"
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    elif [ "$r_https" = "false" ]; then
        $cmd -t "$table" -A "$chain" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    fi
}

# Issue #27: the include-mode chains end without a catch-all, and the daemon is a GID, not one
# of vpn_include_uids, so its upstream DNS queries (and everything else it fetches) were never
# marked and left through the normal network while the included apps went through the tunnel.
# This tail gives the daemon in include mode exactly what the exclude-mode catch-all gives it:
# whatever apply_daemon_gid_rules did not RETURN goes through the tunnel, so route_dns and
# route_https decide the daemon's way out the same way in both modes.
# include_daemon_tail <cmd> <table> <chain> <target args...>
include_daemon_tail() {
    _it_cmd="$1"; _it_table="$2"; _it_chain="$3"; shift 3
    [ "$route_dns" = "false" ] && [ "$route_https" = "false" ] && return 0
    $_it_cmd -t "$_it_table" -A "$_it_chain" -m owner --gid-owner "$BYPASS_GID" "$@"
}

# Issue #33: sockets the daemon opens for apps that WireGuard keeps out of the tunnel are not
# owned by root: HTTPS it fetches for such an app is owned by that app's UID, and its upstream
# DNS for such apps by AID_NOBODY (9999). They leave directly, in both routing modes, before
# the daemon's own (root) rules; the kill switch and the IPv6 leak block let them through too.
# daemon_direct_return <cmd> <table> <chain>
daemon_direct_return() {
    $1 -t "$2" -A "$3" -m owner --gid-owner "$BYPASS_GID" ! --uid-owner 0 -j RETURN
}

# Kill switch exemption for the daemon's own traffic (review https #13): when the user routes
# the daemon's DNS or HTTPS outside the tunnel on purpose, the whole GID stays exempt (old
# behaviour). Otherwise only its DNS ports (53/853) are exempt, so MITM'd HTTPS that the daemon
# fetches for apps cannot leak around a dropped tunnel. DNS keeps working (fail-open).
ks_daemon_exempt() {
    cmd="$1"
    chain="$2"
    if [ "$route_dns" = "false" ] || [ "$route_https" = "false" ]; then
        $cmd -t filter -A "$chain" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        return 0
    fi
    for p in udp tcp; do
        $cmd -t filter -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p "$p" --dport 53 -j RETURN
        $cmd -t filter -A "$chain" -m owner --gid-owner "$BYPASS_GID" -p "$p" --dport 853 -j RETURN
    done
}

cleanup_chain() {
    cmd="$1"
    table="$2"
    chain="$3"
    hook="$4"
    while $cmd -t "$table" -D "$hook" -j "$chain" 2>/dev/null; do :; done
    $cmd -t "$table" -F "$chain" 2>/dev/null || true
    $cmd -t "$table" -X "$chain" 2>/dev/null || true
}

# Kill switch chains alternate between two names, so a reconfigure builds the new one and
# hooks it before the old one is removed (no unprotected gap, review https #2).
WG_KS_CHAIN2="${WG_KS_CHAIN}2"

cleanup_killswitch() {
    for ks in "$WG_KS_CHAIN" "$WG_KS_CHAIN2"; do
        cleanup_chain ipt4 filter "$ks" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$ks" OUTPUT
    done
    return 0
}

# cleanup_firewall [keep_ks]: with keep_ks=1 the kill switch chains stay hooked.
cleanup_firewall() {
    if [ "${1:-0}" != "1" ]; then
        cleanup_killswitch
    fi
    cleanup_chain ipt4 mangle "$WG_CHAIN" OUTPUT
    cleanup_chain ipt4 mangle "$WG_MSS_CHAIN" POSTROUTING
    cleanup_chain ipt4 nat "$WG_NAT_CHAIN" POSTROUTING

    if command -v ip6tables >/dev/null 2>&1; then
        cleanup_chain ipt6 mangle "$WG_CHAIN" OUTPUT
        cleanup_chain ipt6 mangle "$WG_MSS_CHAIN" POSTROUTING
        cleanup_chain ipt6 nat "$WG_NAT_CHAIN" POSTROUTING
        cleanup_chain ipt6 filter "$WG_V6BLK_CHAIN" OUTPUT
    fi
}

# Inputs of the last apply_policy_rules (v1.0.129): `rules` skips the ip rule rebuild while
# they are unchanged. On tmpfs (gone after a reboot); removed with the rules.
WG_POLICY_SIG="${IHATEADS_WG_POLICY_SIG:-/dev/.ihateads_wg_policy.sig}"

cleanup_policy_rules() {
    rm -f "$WG_POLICY_SIG" 2>/dev/null
    if command -v ip >/dev/null 2>&1; then
        for p in "$WG_EXCL_PREF" "$WG_EP_PREF" "$WG_SELF_PREF" "$WG_PREF"; do
            while ip rule del pref "$p" 2>/dev/null; do :; done
            while ip -6 rule del pref "$p" 2>/dev/null; do :; done
        done
    fi
}

# wg_leftovers [keep-ks]: prints "<fam> <table> <hook>" for every built-in hook that still jumps
# into a WireGuard chain (the kill switch is not counted with keep-ks), or that could not be read
# because the xtables lock stayed busy. Empty = the teardown is complete.
wg_leftovers() {
    for _wl_f in 4 6; do
        if [ "$_wl_f" = 6 ]; then
            command -v ip6tables >/dev/null 2>&1 || continue
        fi
        for _wl_th in filter:OUTPUT mangle:OUTPUT mangle:POSTROUTING nat:POSTROUTING; do
            _wl_t="${_wl_th%%:*}"
            _wl_h="${_wl_th#*:}"
            _wl_out="$(ipt$_wl_f -t "$_wl_t" -S "$_wl_h" 2>/dev/null)"
            _wl_rc=$?
            if [ "$_wl_rc" -eq 4 ]; then
                echo "$_wl_f $_wl_t $_wl_h (lock busy)"
                continue
            fi
            [ "$_wl_rc" -eq 0 ] || continue
            _wl_j="$(printf '%s\n' "$_wl_out" | grep -- ' -j IHATEADS_WG')"
            [ "${1:-}" = "keep-ks" ] && _wl_j="$(printf '%s\n' "$_wl_j" | grep -v -- ' -j IHATEADS_WG_KS')"
            [ -n "$_wl_j" ] && echo "$_wl_f $_wl_t $_wl_h"
        done
    done
}

# stop_wg [keep-ks]: keep-ks leaves the kill switch hooked for an immediate re-up by the
# daemon (which runs a full stop if that re-up fails). The rule teardown is verified and done
# once more when a hook is left (xtables lock busy); returns 5 and keeps WG_DIRTY if one stays.
stop_wg() {
    _sw_rc=0
    : > "$WG_DIRTY" 2>/dev/null
    if [ "${1:-}" = "keep-ks" ]; then cleanup_firewall 1; else cleanup_firewall; fi
    if [ -n "$(wg_leftovers "${1:-}")" ]; then
        sleep 1
        if [ "${1:-}" = "keep-ks" ]; then cleanup_firewall 1; else cleanup_firewall; fi
        _sw_left="$(wg_leftovers "${1:-}")"
        if [ -n "$_sw_left" ]; then
            echo "[ihateads-wg] could not remove every rule (xtables lock busy?):" $_sw_left "- will retry" >&2
            _sw_rc=5
        fi
    fi
    [ "$_sw_rc" -eq 0 ] && rm -f "$WG_DIRTY" 2>/dev/null
    cleanup_policy_rules

    if command -v ip >/dev/null 2>&1; then
        ip route flush table "$WG_TABLE" 2>/dev/null || true
        ip -6 route flush table "$WG_TABLE" 2>/dev/null || true
        ip link set dev "$WG_IF" down 2>/dev/null || true
        ip link del dev "$WG_IF" 2>/dev/null || true
    fi
    rm -f "$WG_EP_FILE"

    [ "$_sw_rc" -eq 0 ] && echo "[ihateads-wg] WireGuard stopped and cleaned up."
    return "$_sw_rc"
}

apply_policy_rules() {
    has_v4="$1"
    has_v6="$2"
    ep_host="$3"
    excluded_uids="$(json_get_wg_excluded_uids)"
    active_v4="$(get_active_net_table)"
    active_v6="$(get_active_net6_table)"

    cleanup_policy_rules

    # Always route WireGuard's own outer encrypted UDP packets (fwmark $WG_SELF_MARK) & endpoint IP
    # directly via Android's active network table BEFORE pref 20000 (`local_network` blackhole).
    ip rule add fwmark "$WG_SELF_MARK" lookup "$active_v4" pref "$WG_SELF_PREF" 2>/dev/null || true
    ip -6 rule add fwmark "$WG_SELF_MARK" lookup "$active_v6" pref "$WG_SELF_PREF" 2>/dev/null || true

    case "$ep_host" in
        [0-9]*.[0-9]*.[0-9]*.[0-9]*)
            ip rule add to "${ep_host}/32" lookup "$active_v4" pref "$WG_EP_PREF" 2>/dev/null || true
            ;;
        *:*)
            ip -6 rule add to "${ep_host}/128" lookup "$active_v6" pref "$WG_EP_PREF" 2>/dev/null || true
            ;;
    esac

    for uid in $excluded_uids; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        ip rule add uidrange "${uid}-${uid}" lookup "$active_v4" pref "$WG_EXCL_PREF" 2>/dev/null || true
        ip -6 rule add uidrange "${uid}-${uid}" lookup "$active_v6" pref "$WG_EXCL_PREF" 2>/dev/null || true
    done

    if [ "$has_v4" -eq 1 ]; then
        ip rule add fwmark "$WG_ROUTE_MARK" lookup "$WG_TABLE" pref "$WG_PREF"
    fi
    if [ "$has_v6" -eq 1 ]; then
        ip -6 rule add fwmark "$WG_ROUTE_MARK" lookup "$WG_TABLE" pref "$WG_PREF" 2>/dev/null || true
    fi
    # Inputs of these rules (same format as apply_policy_rules_if_changed), so the first
    # `rules` refresh after `up` / `reload-exclude` does not rebuild them again.
    printf '%s\n' "$has_v4 $has_v6 $ep_host $active_v4 $active_v6 $excluded_uids $WG_SELF_MARK $WG_ROUTE_MARK" > "$WG_POLICY_SIG" 2>/dev/null || true
}

# Policy rules only when their inputs changed (or a rule went missing): a routing mode or
# include-list switch does not touch them, and rebuilding them took ~0.5 s.
apply_policy_rules_if_changed() {
    _pc_sig="$1 $2 $3 $(get_active_net_table) $(get_active_net6_table) $(json_get_wg_excluded_uids) $WG_SELF_MARK $WG_ROUTE_MARK"
    if [ -f "$WG_POLICY_SIG" ] && [ "$(cat "$WG_POLICY_SIG" 2>/dev/null)" = "$_pc_sig" ] \
        && ip rule show 2>/dev/null | grep -q "^${WG_SELF_PREF}:"; then
        if [ "$1" -ne 1 ] || ip rule show 2>/dev/null | grep -q "^${WG_PREF}:"; then
            return 0
        fi
    fi
    apply_policy_rules "$1" "$2" "$3"
}

apply_firewall_rules() {
    has_v4="$1"
    has_v6="$2"
    ep_host="$3"
    excluded_uids="$(json_get_wg_excluded_uids)"
    route_https="$(json_get_route_https)"
    route_dns="$(json_get_route_dns)"
    kill_switch="$(json_get_kill_switch)"
    vpn_mode="$(json_get_vpn_mode)"
    vpn_include_uids="$(json_get_vpn_include_uids)"

    # Keep the current kill switch hooked while everything else is rebuilt.
    cleanup_firewall 1

    if [ "$has_v4" -eq 1 ]; then
        # 1. SNAT / MASQUERADE so packets leaving wg_ihateads carry the WireGuard interface IP
        ipt4 -t nat -N "$WG_NAT_CHAIN" 2>/dev/null || true
        ipt4 -t nat -F "$WG_NAT_CHAIN"
        ipt4 -t nat -A "$WG_NAT_CHAIN" -o "$WG_IF" -j MASQUERADE
        ipt4 -t nat -I POSTROUTING 1 -j "$WG_NAT_CHAIN"

        # 2. TCP MSS clamping to PMTU so HTTPS never fragments/stalls over cellular + WireGuard
        ipt4 -t mangle -N "$WG_MSS_CHAIN" 2>/dev/null || true
        ipt4 -t mangle -F "$WG_MSS_CHAIN"
        ipt4 -t mangle -A "$WG_MSS_CHAIN" -o "$WG_IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
        ipt4 -t mangle -I POSTROUTING 1 -j "$WG_MSS_CHAIN"

        # 3. Mangle OUTPUT marking for table 198 policy routing
        ipt4 -t mangle -N "$WG_CHAIN" 2>/dev/null || true
        ipt4 -t mangle -F "$WG_CHAIN"
        ipt4 -t mangle -A "$WG_CHAIN" -o lo -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 127.0.0.0/8 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 10.0.0.0/8 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 172.16.0.0/12 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 192.168.0.0/16 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 169.254.0.0/16 -j RETURN
        # Never re-route WireGuard's own outer encrypted UDP packets (fwmark $WG_SELF_MARK)
        ipt4 -t mangle -A "$WG_CHAIN" -m mark --mark "$WG_SELF_MARK" -j RETURN
        case "$ep_host" in
            [0-9]*.[0-9]*.[0-9]*.[0-9]*)
                ipt4 -t mangle -A "$WG_CHAIN" -d "${ep_host}/32" -j RETURN
                ;;
        esac
        # Preserve explicit SO_MARK=WG_ROUTE_MARK (used by `POST /api/proxy/test` probe)
        ipt4 -t mangle -A "$WG_CHAIN" -m mark --mark "$WG_ROUTE_MARK" -j RETURN
        for uid in $excluded_uids; do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            ipt4 -t mangle -A "$WG_CHAIN" -m owner --uid-owner "$uid" -j RETURN
        done
        daemon_direct_return ipt4 mangle "$WG_CHAIN"
        apply_daemon_gid_rules ipt4 mangle "$WG_CHAIN" "$route_dns" "$route_https"
        if [ "$vpn_mode" = "include" ]; then
            for uid in $vpn_include_uids; do
                case "$uid" in ''|*[!0-9]*) continue ;; esac
                ipt4 -t mangle -A "$WG_CHAIN" -m owner --uid-owner "$uid" -j MARK --set-mark "$WG_ROUTE_MARK"
            done
            include_daemon_tail ipt4 mangle "$WG_CHAIN" -j MARK --set-mark "$WG_ROUTE_MARK"
        else
            ipt4 -t mangle -A "$WG_CHAIN" -j MARK --set-mark "$WG_ROUTE_MARK"
        fi

        ipt4 -t mangle -I OUTPUT 1 -j "$WG_CHAIN"
    fi

    if [ "$has_v6" -eq 1 ] && command -v ip6tables >/dev/null 2>&1; then
        if has_ip6_nat; then
            ipt6 -t nat -N "$WG_NAT_CHAIN" 2>/dev/null || true
            ipt6 -t nat -F "$WG_NAT_CHAIN"
            ipt6 -t nat -A "$WG_NAT_CHAIN" -o "$WG_IF" -j MASQUERADE
            ipt6 -t nat -I POSTROUTING 1 -j "$WG_NAT_CHAIN"
        fi

        ipt6 -t mangle -N "$WG_MSS_CHAIN" 2>/dev/null || true
        ipt6 -t mangle -F "$WG_MSS_CHAIN"
        ipt6 -t mangle -A "$WG_MSS_CHAIN" -o "$WG_IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
        ipt6 -t mangle -I POSTROUTING 1 -j "$WG_MSS_CHAIN"

        ipt6 -t mangle -N "$WG_CHAIN" 2>/dev/null || true
        ipt6 -t mangle -F "$WG_CHAIN"
        ipt6 -t mangle -A "$WG_CHAIN" -o lo -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -d fe80::/10 -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -d fc00::/7 -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -m mark --mark "$WG_SELF_MARK" -j RETURN
        # Preserve 5G IPv6 DNS TPROXY (TPROXY mark / port 53) so dual-stack WireGuard never overwrites it with WG_ROUTE_MARK
        ipt6 -t mangle -A "$WG_CHAIN" -m mark --mark "$TPROXY_MARK" -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -p udp --dport 53 -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -p tcp --dport 53 -j RETURN
        case "$ep_host" in
            *:*)
                ipt6 -t mangle -A "$WG_CHAIN" -d "${ep_host}/128" -j RETURN
                ;;
        esac
        ipt6 -t mangle -A "$WG_CHAIN" -m mark --mark "$WG_ROUTE_MARK" -j RETURN
        for uid in $excluded_uids; do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            ipt6 -t mangle -A "$WG_CHAIN" -m owner --uid-owner "$uid" -j RETURN
        done
        daemon_direct_return ipt6 mangle "$WG_CHAIN"
        apply_daemon_gid_rules ipt6 mangle "$WG_CHAIN" "$route_dns" "$route_https"
        if [ "$vpn_mode" = "include" ]; then
            for uid in $vpn_include_uids; do
                case "$uid" in ''|*[!0-9]*) continue ;; esac
                ipt6 -t mangle -A "$WG_CHAIN" -m owner --uid-owner "$uid" -j MARK --set-mark "$WG_ROUTE_MARK"
            done
            include_daemon_tail ipt6 mangle "$WG_CHAIN" -j MARK --set-mark "$WG_ROUTE_MARK"
        else
            ipt6 -t mangle -A "$WG_CHAIN" -j MARK --set-mark "$WG_ROUTE_MARK"
        fi

        ipt6 -t mangle -I OUTPUT 2 -j "$WG_CHAIN" 2>/dev/null || ipt6 -t mangle -A OUTPUT -j "$WG_CHAIN"
    elif [ "$has_v4" -eq 1 ] && [ "$(json_get_block_ipv6_on_v4_vpn)" = "true" ] && command -v ip6tables >/dev/null 2>&1; then
        # IPv4-only WireGuard tunnel: reject non-excluded IPv6 traffic so dual-stack apps/browsers
        # fall back immediately to IPv4 through wg_ihateads, WHILE preserving 5G IPv6 DNS TPROXY (TPROXY mark / port 53)!
        WG_ADD_ERR=0
        ipt6 -t filter -N "$WG_V6BLK_CHAIN" 2>/dev/null || true
        ipt6 -t filter -F "$WG_V6BLK_CHAIN"
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -o lo -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d fe80::/10 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d fc00::/7 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m mark --mark "$WG_SELF_MARK" -j RETURN
        # Allow IPv6 DNS (netd UDP/TCP 53 & TPROXY mark) so 5G IPv6-only carrier DNS continues to reach ihateadsd!
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m mark --mark "$TPROXY_MARK" -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -p udp --dport 53 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -p tcp --dport 53 -j RETURN
        case "$ep_host" in
            *:*)
                ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d "${ep_host}/128" -j RETURN
                ;;
        esac
        for uid in $excluded_uids; do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m owner --uid-owner "$uid" -j RETURN
        done
        daemon_direct_return ipt6 filter "$WG_V6BLK_CHAIN"
        apply_daemon_gid_rules ipt6 filter "$WG_V6BLK_CHAIN" "$route_dns" "$route_https"
        if [ "$WG_ADD_ERR" -ne 0 ]; then
            # A missing RETURN (lock busy) would turn the leak block into an IPv6 blackout.
            echo "[ihateads-wg] could not add every exception of the IPv6 leak block; left out (fail open), the next refresh retries." >&2
            cleanup_chain ipt6 filter "$WG_V6BLK_CHAIN" OUTPUT
        elif [ "$vpn_mode" = "include" ]; then
            for uid in $vpn_include_uids; do
                case "$uid" in ''|*[!0-9]*) continue ;; esac
                ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m owner --uid-owner "$uid" -j REJECT
            done
            include_daemon_tail ipt6 filter "$WG_V6BLK_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
            include_daemon_tail ipt6 filter "$WG_V6BLK_CHAIN" -j REJECT
            ipt6 -t filter -I OUTPUT 1 -j "$WG_V6BLK_CHAIN"
        else
            ipt6 -t filter -A "$WG_V6BLK_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
            ipt6 -t filter -A "$WG_V6BLK_CHAIN" -j REJECT
            ipt6 -t filter -I OUTPUT 1 -j "$WG_V6BLK_CHAIN"
        fi
    fi

    # 4. VPN Kill Switch (IHATEADS_WG_KS in filter OUTPUT v4+v6):
    # Rejects any non-tunnel traffic if wg_ihateads drops, while preserving lo, LAN,
    # WG's own outer fwmark (WG_SELF_MARK), endpoint IP, daemon GID, and excluded_uids.
    if [ "$kill_switch" = "true" ]; then
        if ipt4 -t filter -C OUTPUT -j "$WG_KS_CHAIN" 2>/dev/null; then
            ks_new="$WG_KS_CHAIN2"; ks_old="$WG_KS_CHAIN"
        else
            ks_new="$WG_KS_CHAIN"; ks_old="$WG_KS_CHAIN2"
        fi
        cleanup_chain ipt4 filter "$ks_new" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$ks_new" OUTPUT
        ks4_ok=0
        ks6_ok=0
        WG_ADD_ERR=0
        ipt4 -t filter -N "$ks_new" 2>/dev/null || true
        ipt4 -t filter -F "$ks_new"
        ipt4 -t filter -A "$ks_new" -o lo -j RETURN
        ipt4 -t filter -A "$ks_new" -o "$WG_IF" -j RETURN
        ipt4 -t filter -A "$ks_new" -d 127.0.0.0/8 -j RETURN
        ipt4 -t filter -A "$ks_new" -d 10.0.0.0/8 -j RETURN
        ipt4 -t filter -A "$ks_new" -d 172.16.0.0/12 -j RETURN
        ipt4 -t filter -A "$ks_new" -d 192.168.0.0/16 -j RETURN
        ipt4 -t filter -A "$ks_new" -d 169.254.0.0/16 -j RETURN
        ipt4 -t filter -A "$ks_new" -m mark --mark "$WG_SELF_MARK" -j RETURN
        ks_daemon_exempt ipt4 "$ks_new"
        daemon_direct_return ipt4 filter "$ks_new"
        case "$ep_host" in
            [0-9]*.[0-9]*.[0-9]*.[0-9]*)
                ipt4 -t filter -A "$ks_new" -d "${ep_host}/32" -j RETURN
                ;;
        esac
        for uid in $excluded_uids; do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            ipt4 -t filter -A "$ks_new" -m owner --uid-owner "$uid" -j RETURN
        done
        if [ "$WG_ADD_ERR" -ne 0 ]; then
            # Without every RETURN (loopback DNS, the tunnel itself) the kill switch would block
            # everything. Keep the kill switch that is hooked now (if any); the next refresh retries.
            echo "[ihateads-wg] could not add every kill switch exception (IPv4); kept the current one, the next refresh retries." >&2
            cleanup_chain ipt4 filter "$ks_new" OUTPUT
        else
            if [ "$vpn_mode" = "include" ]; then
                for uid in $vpn_include_uids; do
                    case "$uid" in ''|*[!0-9]*) continue ;; esac
                    ipt4 -t filter -A "$ks_new" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                    ipt4 -t filter -A "$ks_new" -m owner --uid-owner "$uid" -j REJECT
                done
            else
                ipt4 -t filter -A "$ks_new" -p tcp -j REJECT --reject-with tcp-reset
                ipt4 -t filter -A "$ks_new" -j REJECT
            fi
            ipt4 -t filter -I OUTPUT 1 -j "$ks_new" && ks4_ok=1
        fi

        WG_ADD_ERR=0
        if has_ip6_filter; then
            ipt6 -t filter -N "$ks_new" 2>/dev/null || true
            ipt6 -t filter -F "$ks_new"
            ipt6 -t filter -A "$ks_new" -o lo -j RETURN
            ipt6 -t filter -A "$ks_new" -o "$WG_IF" -j RETURN
            ipt6 -t filter -A "$ks_new" -d ::1/128 -j RETURN
            ipt6 -t filter -A "$ks_new" -d fe80::/10 -j RETURN
            ipt6 -t filter -A "$ks_new" -d fc00::/7 -j RETURN
            ipt6 -t filter -A "$ks_new" -m mark --mark "$WG_SELF_MARK" -j RETURN
            ipt6 -t filter -A "$ks_new" -m mark --mark "$TPROXY_MARK" -j RETURN
            ipt6 -t filter -A "$ks_new" -p udp --dport 53 -j RETURN
            ipt6 -t filter -A "$ks_new" -p tcp --dport 53 -j RETURN
            ks_daemon_exempt ipt6 "$ks_new"
            daemon_direct_return ipt6 filter "$ks_new"
            case "$ep_host" in
                *:*)
                    ipt6 -t filter -A "$ks_new" -d "${ep_host}/128" -j RETURN
                    ;;
            esac
            for uid in $excluded_uids; do
                case "$uid" in ''|*[!0-9]*) continue ;; esac
                ipt6 -t filter -A "$ks_new" -m owner --uid-owner "$uid" -j RETURN
            done
            if [ "$WG_ADD_ERR" -ne 0 ]; then
                echo "[ihateads-wg] could not add every kill switch exception (IPv6); kept the current one, the next refresh retries." >&2
                cleanup_chain ipt6 filter "$ks_new" OUTPUT
            else
                if [ "$vpn_mode" = "include" ]; then
                    for uid in $vpn_include_uids; do
                        case "$uid" in ''|*[!0-9]*) continue ;; esac
                        ipt6 -t filter -A "$ks_new" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                        ipt6 -t filter -A "$ks_new" -m owner --uid-owner "$uid" -j REJECT
                    done
                else
                    ipt6 -t filter -A "$ks_new" -p tcp -j REJECT --reject-with tcp-reset
                    ipt6 -t filter -A "$ks_new" -j REJECT
                fi
                ipt6 -t filter -I OUTPUT 1 -j "$ks_new" && ks6_ok=1
            fi
        fi
        # The new chain is hooked at OUTPUT 1; only now remove the old one (per family, so a
        # failed build keeps the kill switch that was working).
        [ "$ks4_ok" -eq 1 ] && cleanup_chain ipt4 filter "$ks_old" OUTPUT
        [ "$ks6_ok" -eq 1 ] && command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$ks_old" OUTPUT
    else
        cleanup_killswitch
    fi
}

extract_endpoint_host() {
    ep="$1"
    if [ -n "$ep" ]; then
        case "$ep" in
            \[*\]:*)
                echo "$ep" | sed -n 's/^\[\([^]]*\)\]:.*/\1/p'
                ;;
            *)
                echo "${ep%:*}"
                ;;
        esac
    fi
}

up_wg() {
    if ! ip link show dev "$WG_IF" >/dev/null 2>&1; then
        echo "[ihateads-wg] ERROR: Interface ${WG_IF} does not exist (must be configured via netlink first)." >&2
        exit 1
    fi
    if [ ! -f "$WG_CONF" ]; then
        echo "[ihateads-wg] ERROR: Config not found at ${WG_CONF}" >&2
        exit 1
    fi

    ADDRS="$(wg_conf_get Address)"
    MTU="$(wg_conf_get MTU)"
    ENDPOINT="$(wg_conf_get Endpoint)"
    [ -z "$MTU" ] && MTU="$(json_get_wg_mtu)"
    [ -z "$MTU" ] && MTU="1420"

    if [ -z "$ADDRS" ]; then
        echo "[ihateads-wg] ERROR: Missing Address in ${WG_CONF}" >&2
        exit 1
    fi

    load_json_cache
    ip addr flush dev "$WG_IF" 2>/dev/null || true
    HAS_V4=0
    HAS_V6=0
    OLD_IFS="$IFS"
    IFS=','
    for addr in $ADDRS; do
        IFS="$OLD_IFS"
        a="$(echo "$addr" | tr -d ' \t\r\n')"
        [ -z "$a" ] && { IFS=','; continue; }
        case "$a" in
            *:*)
                ip -6 addr add "$a" dev "$WG_IF" 2>/dev/null && HAS_V6=1 || true
                ;;
            *)
                ip addr add "$a" dev "$WG_IF" 2>/dev/null && HAS_V4=1 || true
                ;;
        esac
        IFS=','
    done
    IFS="$OLD_IFS"

    if [ "$HAS_V4" -eq 0 ] && [ "$HAS_V6" -eq 0 ]; then
        echo "[ihateads-wg] ERROR: Failed to assign any IP address to ${WG_IF}" >&2
        stop_wg >/dev/null 2>&1 || true
        exit 1
    fi

    ip link set mtu "$MTU" dev "$WG_IF" 2>/dev/null || true
    ip link set dev "$WG_IF" up

    sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1 || true
    sysctl -w "net.ipv4.conf.${WG_IF}.rp_filter=0" >/dev/null 2>&1 || true

    if [ "$HAS_V4" -eq 1 ]; then
        ip route replace default dev "$WG_IF" table "$WG_TABLE"
    fi
    if [ "$HAS_V6" -eq 1 ]; then
        ip -6 route replace default dev "$WG_IF" table "$WG_TABLE" 2>/dev/null || true
    fi

    EP_HOST="${1:-}"
    [ -z "$EP_HOST" ] && EP_HOST="$(extract_endpoint_host "$ENDPOINT")"
    [ -n "$EP_HOST" ] && printf '%s\n' "$EP_HOST" > "$WG_EP_FILE" 2>/dev/null || true

    apply_policy_rules "$HAS_V4" "$HAS_V6" "$EP_HOST"
    apply_firewall_rules "$HAS_V4" "$HAS_V6" "$EP_HOST"
    ip route flush cache 2>/dev/null || true
    ip -6 route flush cache 2>/dev/null || true

    echo "[ihateads-wg] WireGuard ${WG_IF} active (table=${WG_TABLE}, net=$(get_active_net_table), mtu=${MTU}, v4=${HAS_V4}, v6=${HAS_V6}, ep=${EP_HOST})."
}

# rules_fast <has_v4> <has_v6> <ep_host>: replace the bodies of the WireGuard chains in place,
# atomically (one iptables-restore --noflush per family, so no packet ever sees a half-built or
# missing chain), when the chains the config wants are exactly the ones hooked now. The rules
# are the ones apply_firewall_rules generates (recorded, not duplicated). Returns 1 (nothing
# changed) when the hooks differ (kill switch / IPv6 block chain switched, a hook lost) or a
# restore fails; the caller then rebuilds the classic way.
rules_fast() {
    command -v iptables-restore >/dev/null 2>&1 || return 1
    command -v iptables-save >/dev/null 2>&1 || return 1
    _rf_dir="${IHATEADS_WG_TMP:-/dev}/.ihateads_wg_rules.$$"
    rm -rf "$_rf_dir"; mkdir -p "$_rf_dir" || return 1
    FW_REC="$_rf_dir/rec"
    : > "$FW_REC"
    apply_firewall_rules "$1" "$2" "$3"
    FW_REC=""
    _rf_rec="$_rf_dir/rec"

    # Live hooks of our chains: "<fam> <table> <hook> <chain>".
    : > "$_rf_dir/live"
    for _rf_f in 4 6; do
        if [ "$_rf_f" = 4 ]; then _rf_save=iptables-save; else _rf_save=ip6tables-save; fi
        command -v "$_rf_save" >/dev/null 2>&1 || continue
        "$_rf_save" 2>/dev/null | awk -v f="$_rf_f" '
            /^\*/ { t = substr($0, 2); next }
            $1 == "-A" && ($2 == "OUTPUT" || $2 == "POSTROUTING") {
                for (i = 3; i < NF; i++) if ($i == "-j" && $(i + 1) ~ /^IHATEADS_WG/) print f, t, $2, $(i + 1)
            }' >> "$_rf_dir/live"
    done
    # The kill switch alternates between two names; keep the one that is hooked now.
    if grep -q " IHATEADS_WG_KS2\$" "$_rf_dir/live" && ! grep -q " IHATEADS_WG_KS\$" "$_rf_dir/live"; then
        sed 's/ IHATEADS_WG_KS / IHATEADS_WG_KS2 /g; s/ IHATEADS_WG_KS$/ IHATEADS_WG_KS2/' "$_rf_rec" > "$_rf_dir/rec2" \
            && _rf_rec="$_rf_dir/rec2"
    fi
    # Hooks the config wants: every -I, and -A into a built-in chain.
    awk '{
        op = 0; for (i = 3; i <= NF; i++) if ($i == "-A" || $i == "-I") { op = i; break }
        if (!op) next
        if ($op == "-A" && $(op + 1) != "OUTPUT" && $(op + 1) != "POSTROUTING") next
        for (i = op + 2; i < NF; i++) if ($i == "-j") { print $1, $2, $(op + 1), $(i + 1); break }
    }' "$_rf_rec" | sort > "$_rf_dir/want"
    sort "$_rf_dir/live" > "$_rf_dir/live.s"
    if ! cmp -s "$_rf_dir/want" "$_rf_dir/live.s" || [ ! -s "$_rf_dir/want" ]; then
        [ -n "${IHATEADS_WG_DEBUG:-}" ] && diff "$_rf_dir/want" "$_rf_dir/live.s" >&2
        rm -rf "$_rf_dir"
        return 1
    fi

    _rf_ok=0
    for _rf_f in 4 6; do
        awk -v f="$_rf_f" '
            $1 != f { next }
            {
                op = 0; for (i = 3; i <= NF; i++) if ($i == "-A") { op = i; break }
                if (!op) next
                ch = $(op + 1); if (ch == "OUTPUT" || ch == "POSTROUTING") next
                t = $2
                if (!(t in seen)) { seen[t] = 1; tabs[++nt] = t }
                if (!((t, ch) in have)) { have[t, ch] = 1; chs[t] = chs[t] " " ch }
                line = "-A"; for (i = op + 1; i <= NF; i++) line = line " " $i
                body[t] = body[t] line "\n"
            }
            END {
                for (k = 1; k <= nt; k++) {
                    t = tabs[k]; printf "*%s\n", t
                    n = split(chs[t], c, " ")
                    for (j = 1; j <= n; j++) printf ":%s - [0:0]\n", c[j]
                    printf "%sCOMMIT\n", body[t]
                }
            }' "$_rf_rec" > "$_rf_dir/r$_rf_f"
        [ -s "$_rf_dir/r$_rf_f" ] || continue
        if [ "$_rf_f" = 4 ]; then _rf_rs=iptables-restore; else _rf_rs=ip6tables-restore; fi
        if ! "$_rf_rs" -w 5 --noflush < "$_rf_dir/r$_rf_f" 2>/dev/null \
            && ! "$_rf_rs" --noflush < "$_rf_dir/r$_rf_f"; then
            _rf_ok=1
            break
        fi
    done
    rm -rf "$_rf_dir"
    return "$_rf_ok"
}

# rules [endpoint_ip] (v1.0.129): what the API runs after a routing change (mode, include /
# exclude lists, route_dns / route_https, kill switch). The tunnel stays up: policy rules are
# rebuilt only when their inputs changed, the chains are replaced in place (rules_fast), and
# only when that is not possible the classic rebuild runs (same as reload-exclude).
rules_refresh() {
    if ! ip link show dev "$WG_IF" >/dev/null 2>&1; then
        echo "[ihateads-wg] ${WG_IF} is not up; nothing to refresh."
        return 0
    fi
    load_json_cache
    HAS_V4=0
    HAS_V6=0
    ip -4 addr show dev "$WG_IF" 2>/dev/null | grep -q 'inet ' && HAS_V4=1
    ip -6 addr show dev "$WG_IF" 2>/dev/null | grep -q 'inet6 ' && HAS_V6=1
    EP_HOST="${1:-}"
    [ -z "$EP_HOST" ] && [ -f "$WG_EP_FILE" ] && EP_HOST="$(cat "$WG_EP_FILE" 2>/dev/null | tr -d '\r\n ')"
    [ -z "$EP_HOST" ] && EP_HOST="$(extract_endpoint_host "$(wg_conf_get Endpoint)")"
    if [ "$HAS_V4" -eq 1 ]; then
        ip route replace default dev "$WG_IF" table "$WG_TABLE" 2>/dev/null || true
    fi
    if [ "$HAS_V6" -eq 1 ]; then
        ip -6 route replace default dev "$WG_IF" table "$WG_TABLE" 2>/dev/null || true
    fi
    apply_policy_rules_if_changed "$HAS_V4" "$HAS_V6" "$EP_HOST"
    if rules_fast "$HAS_V4" "$HAS_V6" "$EP_HOST"; then
        _rr_how=in-place
    else
        apply_firewall_rules "$HAS_V4" "$HAS_V6" "$EP_HOST"
        _rr_how=rebuilt
    fi
    ip route flush cache 2>/dev/null || true
    ip -6 route flush cache 2>/dev/null || true
    echo "[ihateads-wg] Routing rules refreshed (${_rr_how}, mode=$(json_get_vpn_mode), ep=${EP_HOST})."
}

reload_exclude() {
    if ! ip link show dev "$WG_IF" >/dev/null 2>&1; then
        return 0
    fi
    load_json_cache
    HAS_V4=0
    HAS_V6=0
    ip -4 addr show dev "$WG_IF" 2>/dev/null | grep -q 'inet ' && HAS_V4=1
    ip -6 addr show dev "$WG_IF" 2>/dev/null | grep -q 'inet6 ' && HAS_V6=1
    if [ "$HAS_V4" -eq 1 ]; then
        ip route replace default dev "$WG_IF" table "$WG_TABLE" 2>/dev/null || true
    fi
    if [ "$HAS_V6" -eq 1 ]; then
        ip -6 route replace default dev "$WG_IF" table "$WG_TABLE" 2>/dev/null || true
    fi
    ENDPOINT="$(wg_conf_get Endpoint)"
    EP_HOST="${1:-}"
    [ -z "$EP_HOST" ] && [ -f "$WG_EP_FILE" ] && EP_HOST="$(cat "$WG_EP_FILE" 2>/dev/null | tr -d '\r\n ')"
    [ -z "$EP_HOST" ] && EP_HOST="$(extract_endpoint_host "$ENDPOINT")"
    apply_policy_rules "$HAS_V4" "$HAS_V6" "$EP_HOST"
    apply_firewall_rules "$HAS_V4" "$HAS_V6" "$EP_HOST"
    ip route flush cache 2>/dev/null || true
    ip -6 route flush cache 2>/dev/null || true
    echo "[ihateads-wg] Reloaded WireGuard policy & firewall rules (net=$(get_active_net_table), ep=${EP_HOST})."
}

# Something IHateAds set up for the tunnel is still in place (interface, policy rules or the
# mark chain). Read-only.
wg_rules_present() {
    command -v ip >/dev/null 2>&1 || return 1
    ip link show dev "$WG_IF" >/dev/null 2>&1 && return 0
    ip rule show 2>/dev/null | grep -Eq "^(${WG_EXCL_PREF}|${WG_EP_PREF}|${WG_SELF_PREF}|${WG_PREF}):" && return 0
    ip -6 rule show 2>/dev/null | grep -Eq "^(${WG_EXCL_PREF}|${WG_EP_PREF}|${WG_SELF_PREF}|${WG_PREF}):" && return 0
    ipt4 -t mangle -S "$WG_CHAIN" >/dev/null 2>&1
    # 4 = the xtables lock stayed busy: unknown counts as present, so the fail-open still runs.
    case "$?" in 0|4) return 0 ;; esac
    return 1
}

# failopen: the daemon is gone or wedged (supervisor). Nothing re-points the tunnel's outer
# route on a network change any more, so with the kill switch OFF the policy routing and mark
# chains come off and apps use the normal network (fail open). With the kill switch ON
# everything stays as it is: the user asked for no traffic outside the tunnel.
failopen_wg() {
    load_json_cache
    if [ "$(json_get_kill_switch)" = "true" ]; then
        rm -f "$WG_DIRTY" 2>/dev/null
        echo "[ihateads-wg] fail open: kill switch is on, tunnel routing kept."
        return 0
    fi
    if ! wg_rules_present && [ ! -e "$WG_DIRTY" ]; then
        return 0
    fi
    stop_wg
}

show_status() {
    if ip link show dev "$WG_IF" >/dev/null 2>&1; then
        echo "status=active"
        ip addr show dev "$WG_IF"
        return 0
    else
        echo "status=inactive"
        return 1
    fi
}

# Off-device tests source this file for its functions only.
if [ -n "${IHATEADS_WG_LIB:-}" ]; then
    return 0 2>/dev/null || exit 0
fi

# 0 when <pid> is alive and still a shell running this script (not a reused pid).
wg_lock_owner_alive() {
    kill -0 "$1" 2>/dev/null || return 1
    [ -r "/proc/$1/cmdline" ] || return 0
    case "$(cat "/proc/$1/cmdline" 2>/dev/null)" in *wireguard*) return 0 ;; esac
    return 1
}

# wg_lock_older_than <dir> <seconds>: 0 when <dir> was created more than <seconds> ago.
wg_lock_older_than() {
    # Seconds since boot written by the owner (monotonic, counts sleep): a boot-time clock
    # correction (NITZ / NTP) can never make a live lock look stale.
    _lt_u="$(cat "$1.up" 2>/dev/null)"
    _lt_now="$(cut -d. -f1 /proc/uptime 2>/dev/null)"
    case "$_lt_u:$_lt_now" in
        [0-9]*:[0-9]*)
            case "$_lt_u$_lt_now" in *[!0-9]*) ;; *) [ $((_lt_now - _lt_u)) -gt "$2" ]; return $? ;; esac
            ;;
    esac
    _lt_m="$(stat -c %Y "$1" 2>/dev/null)"
    _lt_n="$(date +%s 2>/dev/null)"
    case "$_lt_m:$_lt_n" in
        :*|*:|*[!0-9:]*)
            [ -n "$(find "$1" -maxdepth 0 -mmin +$(( $2 / 60 )) 2>/dev/null)" ]
            return $?
            ;;
    esac
    [ $((_lt_n - _lt_m)) -gt "$2" ]
}

# Serialize runs (finding 9 / NET #10): `reload-exclude` from the daemon's network watcher
# used to tear down and rebuild the kill switch concurrently with `up` from the API.
WG_LOCK_DIR="/dev/.ihateads_wg.lock"
wg_acquire_lock() {
    n=0
    while ! mkdir "$WG_LOCK_DIR" 2>/dev/null; do
        # Break a stale lock only when its owner (pid in $WG_LOCK_DIR.pid, v1.0.123) is gone, or
        # when the lock is older than 120 s (a run that old has been killed by its caller's
        # deadline). `continue` only when the break really happened, so a lock that cannot be
        # removed waits (and times out) instead of spinning without sleep.
        _lo="$(cat "$WG_LOCK_DIR.pid" 2>/dev/null)"
        case "$_lo" in ''|*[!0-9]*) _lo="" ;; esac
        if { [ -n "$_lo" ] && [ "$_lo" != "$$" ] && ! wg_lock_owner_alive "$_lo"; } \
            || wg_lock_older_than "$WG_LOCK_DIR" 120; then
            rm -f "$WG_LOCK_DIR.up" 2>/dev/null
            rmdir "$WG_LOCK_DIR" 2>/dev/null && continue
        fi
        n=$((n + 1))
        [ "$n" -ge 60 ] && return 1
        sleep 0.5 2>/dev/null || sleep 1
    done
    # Owner pid lives NEXT to the dir (a file inside it would make older scripts' `rmdir`
    # fail). Release removes the lock only while it is still ours: a run whose lock was
    # broken never deletes the next owner's lock on exit.
    cut -d. -f1 /proc/uptime > "$WG_LOCK_DIR.up" 2>/dev/null
    echo "$$" > "$WG_LOCK_DIR.pid" 2>/dev/null
    trap 'wg_acquire_lock_release' EXIT
    trap 'wg_acquire_lock_release; exit 1' INT TERM
    return 0
}

wg_acquire_lock_release() {
    if [ "$(cat "$WG_LOCK_DIR.pid" 2>/dev/null)" = "$$" ]; then
        rm -f "$WG_LOCK_DIR.pid" "$WG_LOCK_DIR.up" 2>/dev/null
        rmdir "$WG_LOCK_DIR" 2>/dev/null
    fi
}

case "${1:-status}" in
    stop|failopen)
        # Fail-open path: never skip a stop because of lock contention.
        wg_acquire_lock || echo "[ihateads-wg] WARNING: lock busy for 30s, stopping anyway" >&2
        ;;
    up|start|reload-exclude|rules)
        wg_acquire_lock || { echo "[ihateads-wg] lock busy for 30s; skipped $1" >&2; exit 2; }
        ;;
esac

case "${1:-status}" in
    up|start)
        up_wg "${2:-}"
        ;;
    reload-exclude)
        reload_exclude "${2:-}"
        ;;
    rules)
        rules_refresh "${2:-}"
        ;;
    stop)
        stop_wg "${2:-}"
        exit $?
        ;;
    failopen)
        failopen_wg
        exit $?
        ;;
    status)
        show_status
        ;;
    check)
        if check_kernel_wg; then
            echo "wg_supported=true"
            exit 0
        else
            echo "wg_supported=false"
            exit 1
        fi
        ;;
    *)
        echo "Usage: $0 {up|reload-exclude|rules|stop|failopen|status|check}" >&2
        exit 1
        ;;
esac
