#!/system/bin/sh
# IHateAds Zero-VPN-Slot Root WireGuard routing manager
# Expects ihateadsd to create & configure wg_ihateads via Linux Generic Netlink (fwmark 0x1ae)
# BEFORE calling `wireguard.sh up <endpoint_ip>`.
# Includes:
# - Active Android network table detection (pref 9995/9996/9997) so fwmark 0x1ae outer WG UDP
#   packets never hit Android's `20000: fwmark 0x0/0x10000 lookup local_network` blackhole
# - MASQUERADE SNAT + TCPMSS PMTU clamping + src_valid_mark/rp_filter sysctls
# - IPv6 leak block on IPv4-only tunnels (preserving 0x1ad / port 53 IPv6 DNS TPROXY)
# - Per-UID split-tunneling (`excluded_uids`)
# Usage: wireguard.sh {up|reload-exclude|stop|status|check}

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
WG_SELF_MARK="0x1ae"
WG_ROUTE_MARK="0x1af"
WG_EXCL_PREF="9995"
WG_EP_PREF="9996"
WG_SELF_PREF="9997"
WG_PREF="9998"
BYPASS_GID="${IHATEADS_BYPASS_GID:-19999}"

IPT_WAIT=""
if iptables -w 5 -L -n >/dev/null 2>&1; then
    IPT_WAIT="-w 5"
fi

ipt4() { iptables $IPT_WAIT "$@"; }
ipt6() { ip6tables $IPT_WAIT "$@"; }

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
json_strip_userscripts() {
    [ -f "$CONFIG_FILE" ] || return 0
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

list_user_ids() {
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

cleanup_policy_rules() {
    if command -v ip >/dev/null 2>&1; then
        for p in "$WG_EXCL_PREF" "$WG_EP_PREF" "$WG_SELF_PREF" "$WG_PREF"; do
            while ip rule del pref "$p" 2>/dev/null; do :; done
            while ip -6 rule del pref "$p" 2>/dev/null; do :; done
        done
    fi
}

# stop_wg [keep-ks]: keep-ks leaves the kill switch hooked for an immediate re-up by the
# daemon (which runs a full stop if that re-up fails).
stop_wg() {
    if [ "${1:-}" = "keep-ks" ]; then cleanup_firewall 1; else cleanup_firewall; fi
    cleanup_policy_rules

    if command -v ip >/dev/null 2>&1; then
        ip route flush table "$WG_TABLE" 2>/dev/null || true
        ip -6 route flush table "$WG_TABLE" 2>/dev/null || true
        ip link set dev "$WG_IF" down 2>/dev/null || true
        ip link del dev "$WG_IF" 2>/dev/null || true
    fi
    rm -f "$WG_EP_FILE"

    echo "[ihateads-wg] WireGuard stopped and cleaned up."
}

apply_policy_rules() {
    has_v4="$1"
    has_v6="$2"
    ep_host="$3"
    excluded_uids="$(json_get_excluded_uids)"
    active_v4="$(get_active_net_table)"
    active_v6="$(get_active_net6_table)"

    cleanup_policy_rules

    # Always route WireGuard's own outer encrypted UDP packets (fwmark 0x1ae) & endpoint IP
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
}

apply_firewall_rules() {
    has_v4="$1"
    has_v6="$2"
    ep_host="$3"
    excluded_uids="$(json_get_excluded_uids)"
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
        # Never re-route WireGuard's own outer encrypted UDP packets (fwmark 0x1ae)
        ipt4 -t mangle -A "$WG_CHAIN" -m mark --mark "$WG_SELF_MARK" -j RETURN
        case "$ep_host" in
            [0-9]*.[0-9]*.[0-9]*.[0-9]*)
                ipt4 -t mangle -A "$WG_CHAIN" -d "${ep_host}/32" -j RETURN
                ;;
        esac
        # Preserve explicit SO_MARK=0x1af (used by `POST /api/proxy/test` probe)
        ipt4 -t mangle -A "$WG_CHAIN" -m mark --mark "$WG_ROUTE_MARK" -j RETURN
        for uid in $excluded_uids; do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            ipt4 -t mangle -A "$WG_CHAIN" -m owner --uid-owner "$uid" -j RETURN
        done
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
        # Preserve 5G IPv6 DNS TPROXY (0x1ad / port 53) so dual-stack WireGuard never overwrites 0x1ad -> 0x1af
        ipt6 -t mangle -A "$WG_CHAIN" -m mark --mark 0x1ad -j RETURN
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
        # fall back immediately to IPv4 through wg_ihateads, WHILE preserving 5G IPv6 DNS TPROXY (0x1ad / port 53)!
        ipt6 -t filter -N "$WG_V6BLK_CHAIN" 2>/dev/null || true
        ipt6 -t filter -F "$WG_V6BLK_CHAIN"
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -o lo -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d fe80::/10 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d fc00::/7 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m mark --mark "$WG_SELF_MARK" -j RETURN
        # Allow IPv6 DNS (netd UDP/TCP 53 & TPROXY 0x1ad) so 5G IPv6-only carrier DNS continues to reach ihateadsd!
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m mark --mark 0x1ad -j RETURN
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
        apply_daemon_gid_rules ipt6 filter "$WG_V6BLK_CHAIN" "$route_dns" "$route_https"
        if [ "$vpn_mode" = "include" ]; then
            for uid in $vpn_include_uids; do
                case "$uid" in ''|*[!0-9]*) continue ;; esac
                ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m owner --uid-owner "$uid" -j REJECT
            done
            include_daemon_tail ipt6 filter "$WG_V6BLK_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
            include_daemon_tail ipt6 filter "$WG_V6BLK_CHAIN" -j REJECT
        else
            ipt6 -t filter -A "$WG_V6BLK_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
            ipt6 -t filter -A "$WG_V6BLK_CHAIN" -j REJECT
        fi

        ipt6 -t filter -I OUTPUT 1 -j "$WG_V6BLK_CHAIN"
    fi

    # 4. VPN Kill Switch (IHATEADS_WG_KS in filter OUTPUT v4+v6):
    # Rejects any non-tunnel traffic if wg_ihateads drops, while preserving lo, LAN,
    # WG's own outer fwmark 0x1ae, endpoint IP, daemon GID, and excluded_uids.
    if [ "$kill_switch" = "true" ]; then
        if ipt4 -t filter -C OUTPUT -j "$WG_KS_CHAIN" 2>/dev/null; then
            ks_new="$WG_KS_CHAIN2"; ks_old="$WG_KS_CHAIN"
        else
            ks_new="$WG_KS_CHAIN"; ks_old="$WG_KS_CHAIN2"
        fi
        cleanup_chain ipt4 filter "$ks_new" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$ks_new" OUTPUT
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
        case "$ep_host" in
            [0-9]*.[0-9]*.[0-9]*.[0-9]*)
                ipt4 -t filter -A "$ks_new" -d "${ep_host}/32" -j RETURN
                ;;
        esac
        for uid in $excluded_uids; do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            ipt4 -t filter -A "$ks_new" -m owner --uid-owner "$uid" -j RETURN
        done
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
        ipt4 -t filter -I OUTPUT 1 -j "$ks_new"

        if has_ip6_filter; then
            ipt6 -t filter -N "$ks_new" 2>/dev/null || true
            ipt6 -t filter -F "$ks_new"
            ipt6 -t filter -A "$ks_new" -o lo -j RETURN
            ipt6 -t filter -A "$ks_new" -o "$WG_IF" -j RETURN
            ipt6 -t filter -A "$ks_new" -d ::1/128 -j RETURN
            ipt6 -t filter -A "$ks_new" -d fe80::/10 -j RETURN
            ipt6 -t filter -A "$ks_new" -d fc00::/7 -j RETURN
            ipt6 -t filter -A "$ks_new" -m mark --mark "$WG_SELF_MARK" -j RETURN
            ipt6 -t filter -A "$ks_new" -m mark --mark 0x1ad -j RETURN
            ipt6 -t filter -A "$ks_new" -p udp --dport 53 -j RETURN
            ipt6 -t filter -A "$ks_new" -p tcp --dport 53 -j RETURN
            ks_daemon_exempt ipt6 "$ks_new"
            case "$ep_host" in
                *:*)
                    ipt6 -t filter -A "$ks_new" -d "${ep_host}/128" -j RETURN
                    ;;
            esac
            for uid in $excluded_uids; do
                case "$uid" in ''|*[!0-9]*) continue ;; esac
                ipt6 -t filter -A "$ks_new" -m owner --uid-owner "$uid" -j RETURN
            done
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
            ipt6 -t filter -I OUTPUT 1 -j "$ks_new"
        fi
        # New chain is hooked at OUTPUT 1 (v4 + v6); now remove the old one.
        cleanup_chain ipt4 filter "$ks_old" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$ks_old" OUTPUT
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

reload_exclude() {
    if ! ip link show dev "$WG_IF" >/dev/null 2>&1; then
        return 0
    fi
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

# Serialize runs (finding 9 / NET #10): `reload-exclude` from the daemon's network watcher
# used to tear down and rebuild the kill switch concurrently with `up` from the API.
WG_LOCK_DIR="/dev/.ihateads_wg.lock"
wg_acquire_lock() {
    n=0
    while ! mkdir "$WG_LOCK_DIR" 2>/dev/null; do
        # Break a stale lock: its owner (pid in $WG_LOCK_DIR.pid, v1.0.123) is gone, or it is older
        # than 60 s (killed run / pre-1.0.123 owner). `continue` only when the break really
        # happened, so a lock that cannot be removed waits (and times out) instead of
        # spinning without sleep.
        _lo="$(cat "$WG_LOCK_DIR.pid" 2>/dev/null)"
        case "$_lo" in ''|*[!0-9]*) _lo="" ;; esac
        if { [ -n "$_lo" ] && [ "$_lo" != "$$" ] && ! kill -0 "$_lo" 2>/dev/null; } \
            || [ -n "$(find "$WG_LOCK_DIR" -maxdepth 0 -mmin +1 2>/dev/null)" ]; then
            rmdir "$WG_LOCK_DIR" 2>/dev/null && continue
        fi
        n=$((n + 1))
        [ "$n" -ge 60 ] && return 1
        sleep 0.5 2>/dev/null || sleep 1
    done
    # Owner pid lives NEXT to the dir (a file inside it would make older scripts' `rmdir`
    # fail). Release removes the lock only while it is still ours: a run whose lock was
    # broken never deletes the next owner's lock on exit.
    echo "$$" > "$WG_LOCK_DIR.pid" 2>/dev/null
    trap 'wg_acquire_lock_release' EXIT
    trap 'wg_acquire_lock_release; exit 1' INT TERM
    return 0
}

wg_acquire_lock_release() {
    if [ "$(cat "$WG_LOCK_DIR.pid" 2>/dev/null)" = "$$" ]; then
        rm -f "$WG_LOCK_DIR.pid" 2>/dev/null
        rmdir "$WG_LOCK_DIR" 2>/dev/null
    fi
}

case "${1:-status}" in
    stop)
        # Fail-open path: never skip a stop because of lock contention.
        wg_acquire_lock || echo "[ihateads-wg] WARNING: lock busy for 30s, stopping anyway" >&2
        ;;
    up|start|reload-exclude)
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
    stop)
        stop_wg "${2:-}"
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
        echo "Usage: $0 {up|reload-exclude|stop|status|check}" >&2
        exit 1
        ;;
esac
