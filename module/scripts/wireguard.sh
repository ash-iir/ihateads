#!/system/bin/sh
# IHateAds Zero-VPN-Slot Root WireGuard routing manager
# Expects ihateadsd to create & configure wg_ihateads via Linux Generic Netlink (fwmark 0x1ae)
# BEFORE calling `wireguard.sh up <endpoint_ip>`.
# Includes MASQUERADE SNAT, TCPMSS PMTU clamping, src_valid_mark/rp_filter sysctls,
# IPv6 leak protection on IPv4-only tunnels, and excluded_uids split-tunneling.
# Usage: wireguard.sh {up|reload-exclude|stop|status|check}

DATA_DIR="/data/adb/ihateads"
CONFIG_FILE="${DATA_DIR}/config.json"
WG_CONF="${DATA_DIR}/wg0.conf"
WG_IF="wg_ihateads"
WG_CHAIN="IHATEADS_WG"
WG_NAT_CHAIN="IHATEADS_WG_NAT"
WG_MSS_CHAIN="IHATEADS_WG_MSS"
WG_V6BLK_CHAIN="IHATEADS_WG6_BLK"
WG_TABLE="198"
WG_SELF_MARK="0x1ae"
WG_ROUTE_MARK="0x1af"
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

json_get_excluded_uids() {
    [ -f "$CONFIG_FILE" ] || return 0
    tr -d '\r\n' < "$CONFIG_FILE" \
        | sed -n 's/.*"excluded_uids"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' \
        | tr ',' ' ' \
        | tr -cd '0-9 '
}

json_get_route_https() {
    [ -f "$CONFIG_FILE" ] || { echo "true"; return 0; }
    val="$(tr -d '\r\n' < "$CONFIG_FILE" | sed -n 's/.*"route_https"[[:space:]]*:[[:space:]]*\([a-z][a-z]*\).*/\1/p')"
    echo "${val:-true}"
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

cleanup_firewall() {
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

stop_wg() {
    cleanup_firewall

    if command -v ip >/dev/null 2>&1; then
        while ip rule del pref "$WG_PREF" 2>/dev/null; do :; done
        ip route flush table "$WG_TABLE" 2>/dev/null || true
        while ip -6 rule del pref "$WG_PREF" 2>/dev/null; do :; done
        ip -6 route flush table "$WG_TABLE" 2>/dev/null || true
        ip link set dev "$WG_IF" down 2>/dev/null || true
        ip link del dev "$WG_IF" 2>/dev/null || true
    fi

    echo "[ihateads-wg] WireGuard stopped and cleaned up."
}

apply_firewall_rules() {
    has_v4="$1"
    has_v6="$2"
    ep_host="$3"
    excluded_uids="$(json_get_excluded_uids)"
    route_https="$(json_get_route_https)"

    cleanup_firewall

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
        if [ "$route_https" = "false" ]; then
            ipt4 -t mangle -A "$WG_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        fi
        ipt4 -t mangle -A "$WG_CHAIN" -j MARK --set-mark "$WG_ROUTE_MARK"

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
        if [ "$route_https" = "false" ]; then
            ipt6 -t mangle -A "$WG_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        fi
        ipt6 -t mangle -A "$WG_CHAIN" -j MARK --set-mark "$WG_ROUTE_MARK"

        ipt6 -t mangle -I OUTPUT 2 -j "$WG_CHAIN" 2>/dev/null || ipt6 -t mangle -A OUTPUT -j "$WG_CHAIN"
    elif [ "$has_v4" -eq 1 ] && command -v ip6tables >/dev/null 2>&1; then
        # IPv4-only WireGuard tunnel: reject non-excluded IPv6 traffic so dual-stack apps/browsers
        # fall back immediately to IPv4 through wg_ihateads without IPv6 IP leaks or stalls.
        ipt6 -t filter -N "$WG_V6BLK_CHAIN" 2>/dev/null || true
        ipt6 -t filter -F "$WG_V6BLK_CHAIN"
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -o lo -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d fe80::/10 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d fc00::/7 -j RETURN
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m mark --mark "$WG_SELF_MARK" -j RETURN
        case "$ep_host" in
            *:*)
                ipt6 -t filter -A "$WG_V6BLK_CHAIN" -d "${ep_host}/128" -j RETURN
                ;;
        esac
        for uid in $excluded_uids; do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m owner --uid-owner "$uid" -j RETURN
        done
        if [ "$route_https" = "false" ]; then
            ipt6 -t filter -A "$WG_V6BLK_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        fi
        ipt6 -t filter -A "$WG_V6BLK_CHAIN" -j REJECT

        ipt6 -t filter -I OUTPUT 1 -j "$WG_V6BLK_CHAIN"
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
    [ -z "$MTU" ] && MTU="1280"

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

    # Ensure kernel accepts incoming WireGuard replies under fwmark policy routing (rp_filter / src_valid_mark)
    sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1 || true
    sysctl -w "net.ipv4.conf.${WG_IF}.rp_filter=0" >/dev/null 2>&1 || true

    if [ "$HAS_V4" -eq 1 ]; then
        ip route replace default dev "$WG_IF" table "$WG_TABLE"
        while ip rule del pref "$WG_PREF" 2>/dev/null; do :; done
        ip rule add fwmark "$WG_ROUTE_MARK" lookup "$WG_TABLE" pref "$WG_PREF"
    fi

    if [ "$HAS_V6" -eq 1 ]; then
        ip -6 route replace default dev "$WG_IF" table "$WG_TABLE" 2>/dev/null || true
        while ip -6 rule del pref "$WG_PREF" 2>/dev/null; do :; done
        ip -6 rule add fwmark "$WG_ROUTE_MARK" lookup "$WG_TABLE" pref "$WG_PREF" 2>/dev/null || true
    fi

    EP_HOST="${1:-}"
    [ -z "$EP_HOST" ] && EP_HOST="$(extract_endpoint_host "$ENDPOINT")"
    apply_firewall_rules "$HAS_V4" "$HAS_V6" "$EP_HOST"

    echo "[ihateads-wg] WireGuard ${WG_IF} active (table=${WG_TABLE}, mtu=${MTU}, v4=${HAS_V4}, v6=${HAS_V6}, ep=${EP_HOST})."
}

reload_exclude() {
    if ! ip link show dev "$WG_IF" >/dev/null 2>&1; then
        return 0
    fi
    HAS_V4=0
    HAS_V6=0
    ip -4 addr show dev "$WG_IF" 2>/dev/null | grep -q 'inet ' && HAS_V4=1
    ip -6 addr show dev "$WG_IF" 2>/dev/null | grep -q 'inet6 ' && HAS_V6=1
    ENDPOINT="$(wg_conf_get Endpoint)"
    EP_HOST="${1:-$(extract_endpoint_host "$ENDPOINT")}"
    apply_firewall_rules "$HAS_V4" "$HAS_V6" "$EP_HOST"
    echo "[ihateads-wg] Reloaded WireGuard firewall & excluded UIDs."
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

case "${1:-status}" in
    up|start)
        up_wg "${2:-}"
        ;;
    reload-exclude)
        reload_exclude "${2:-}"
        ;;
    stop)
        stop_wg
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
