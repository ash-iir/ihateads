#!/system/bin/sh
# IHateAds Zero-VPN-Slot Root WireGuard manager
# Uses kernel WireGuard (wg_ihateads) + mangle policy routing (table 198) without touching Android's VPN slot.
# Usage: wireguard.sh {start|stop|reload|status|check}

DATA_DIR="/data/adb/ihateads"
WG_CONF="${DATA_DIR}/wg0.conf"
WG_STRIPPED="${DATA_DIR}/.wg0.stripped.conf"
WG_IF="wg_ihateads"
WG_CHAIN="IHATEADS_WG"
WG_TABLE="198"
WG_MARK="0x1ae"
WG_SELF_MARK="0x1af"
WG_PREF="9998"
BYPASS_GID="${IHATEADS_BYPASS_GID:-19999}"

IPT_WAIT=""
if iptables -w 5 -L -n >/dev/null 2>&1; then
    IPT_WAIT="-w 5"
fi

ipt4() { iptables $IPT_WAIT "$@"; }
ipt6() { ip6tables $IPT_WAIT "$@"; }

find_wg_bin() {
    for p in \
        "$(command -v wg 2>/dev/null || true)" \
        /data/adb/modules/ihateads/bin/wg \
        /data/adb/ksu/bin/wg \
        /data/adb/ap/bin/wg \
        /data/adb/magisk/wg \
        /system/bin/wg \
        /system/xbin/wg \
        /data/user/0/com.agy/files/usr/bin/wg; do
        [ -n "$p" ] && [ -x "$p" ] && { echo "$p"; return 0; }
    done
    return 1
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

# Extract a key value from wg0.conf (case-insensitive key, trimmed)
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

# Build a wg-setconf-compatible config (strips Address, DNS, MTU, Table, PreUp/PostUp/etc.)
write_stripped_conf() {
    awk '
    /^[[:space:]]*[#;]/ { next }
    /^[[:space:]]*\[/ { print; next }
    /^[[:space:]]*$/ { next }
    {
        idx = index($0, "=")
        if (idx == 0) next
        lhs = substr($0, 1, idx - 1)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", lhs)
        kl = tolower(lhs)
        if (kl == "privatekey" || kl == "listenport" || kl == "fwmark" ||
            kl == "publickey" || kl == "presharedkey" || kl == "endpoint" ||
            kl == "allowedips" || kl == "persistentkeepalive") {
            print
        }
    }' "$WG_CONF" > "$WG_STRIPPED"
    chmod 0600 "$WG_STRIPPED"
}

cleanup_mangle() {
    while ipt4 -t mangle -D OUTPUT -j "$WG_CHAIN" 2>/dev/null; do :; done
    ipt4 -t mangle -F "$WG_CHAIN" 2>/dev/null || true
    ipt4 -t mangle -X "$WG_CHAIN" 2>/dev/null || true

    if command -v ip6tables >/dev/null 2>&1; then
        while ipt6 -t mangle -D OUTPUT -j "$WG_CHAIN" 2>/dev/null; do :; done
        ipt6 -t mangle -F "$WG_CHAIN" 2>/dev/null || true
        ipt6 -t mangle -X "$WG_CHAIN" 2>/dev/null || true
    fi
}

stop_wg() {
    cleanup_mangle

    if command -v ip >/dev/null 2>&1; then
        while ip rule del pref "$WG_PREF" 2>/dev/null; do :; done
        ip route flush table "$WG_TABLE" 2>/dev/null || true
        while ip -6 rule del pref "$WG_PREF" 2>/dev/null; do :; done
        ip -6 route flush table "$WG_TABLE" 2>/dev/null || true
        ip link set dev "$WG_IF" down 2>/dev/null || true
        ip link del dev "$WG_IF" 2>/dev/null || true
    fi

    rm -f "$WG_STRIPPED"
    echo "[ihateads-wg] WireGuard stopped and cleaned up."
}

start_wg() {
    if [ ! -f "$WG_CONF" ]; then
        echo "[ihateads-wg] ERROR: Config not found at ${WG_CONF}" >&2
        exit 1
    fi

    if ! check_kernel_wg; then
        echo "[ihateads-wg] ERROR: Kernel does not support WireGuard interfaces." >&2
        exit 1
    fi

    WG_BIN="$(find_wg_bin || true)"
    if [ -z "$WG_BIN" ]; then
        echo "[ihateads-wg] ERROR: 'wg' CLI tool not found (required to load WireGuard keys into kernel)." >&2
        exit 1
    fi

    stop_wg >/dev/null 2>&1 || true

    ADDRS="$(wg_conf_get Address)"
    MTU="$(wg_conf_get MTU)"
    ENDPOINT="$(wg_conf_get Endpoint)"
    ALLOWED="$(wg_conf_get AllowedIPs)"
    [ -z "$MTU" ] && MTU="1280"
    [ -z "$ALLOWED" ] && ALLOWED="0.0.0.0/0, ::/0"

    if ! ip link add dev "$WG_IF" type wireguard; then
        echo "[ihateads-wg] ERROR: Failed to create ${WG_IF}" >&2
        exit 1
    fi

    write_stripped_conf
    if ! "$WG_BIN" setconf "$WG_IF" "$WG_STRIPPED"; then
        echo "[ihateads-wg] ERROR: wg setconf failed on ${WG_CONF}" >&2
        stop_wg >/dev/null 2>&1 || true
        exit 1
    fi

    # Mark WireGuard's own encrypted UDP packets so they never loop back into table 198
    "$WG_BIN" set "$WG_IF" fwmark "$WG_SELF_MARK" 2>/dev/null || true

    # Assign interface IPv4 / IPv6 addresses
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

    ip link set mtu "$MTU" dev "$WG_IF" 2>/dev/null || true
    ip link set dev "$WG_IF" up

    # Extract endpoint host/IP to exclude from tunnel routing (prevents routing loop)
    EP_HOST=""
    if [ -n "$ENDPOINT" ]; then
        case "$ENDPOINT" in
            \[*\]:*)
                EP_HOST="$(echo "$ENDPOINT" | sed -n 's/^\[\([^]]*\)\]:.*/\1/p')"
                ;;
            *)
                EP_HOST="${ENDPOINT%:*}"
                ;;
        esac
    fi

    # Configure IPv4 policy routing (table 198) + mangle mark (Zero Android VPN slot!)
    if [ "$HAS_V4" -eq 1 ]; then
        ip route replace default dev "$WG_IF" table "$WG_TABLE"
        while ip rule del pref "$WG_PREF" 2>/dev/null; do :; done
        ip rule add fwmark "$WG_MARK" lookup "$WG_TABLE" pref "$WG_PREF"

        ipt4 -t mangle -N "$WG_CHAIN" 2>/dev/null || true
        ipt4 -t mangle -F "$WG_CHAIN"
        ipt4 -t mangle -A "$WG_CHAIN" -o lo -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 127.0.0.0/8 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 10.0.0.0/8 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 172.16.0.0/12 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 192.168.0.0/16 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -d 169.254.0.0/16 -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -m mark --mark "$WG_SELF_MARK" -j RETURN
        ipt4 -t mangle -A "$WG_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        case "$EP_HOST" in
            [0-9]*.[0-9]*.[0-9]*.[0-9]*)
                ipt4 -t mangle -A "$WG_CHAIN" -d "${EP_HOST}/32" -j RETURN
                ;;
        esac
        ipt4 -t mangle -A "$WG_CHAIN" -j MARK --set-mark "$WG_MARK"

        while ipt4 -t mangle -D OUTPUT -j "$WG_CHAIN" 2>/dev/null; do :; done
        ipt4 -t mangle -I OUTPUT 1 -j "$WG_CHAIN"
    fi

    # Configure IPv6 policy routing (table 198) when IPv6 address is present
    if [ "$HAS_V6" -eq 1 ] && command -v ip6tables >/dev/null 2>&1; then
        ip -6 route replace default dev "$WG_IF" table "$WG_TABLE" 2>/dev/null || true
        while ip -6 rule del pref "$WG_PREF" 2>/dev/null; do :; done
        ip -6 rule add fwmark "$WG_MARK" lookup "$WG_TABLE" pref "$WG_PREF" 2>/dev/null || true

        ipt6 -t mangle -N "$WG_CHAIN" 2>/dev/null || true
        ipt6 -t mangle -F "$WG_CHAIN"
        ipt6 -t mangle -A "$WG_CHAIN" -o lo -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -d fe80::/10 -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -d fc00::/7 -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -m mark --mark "$WG_SELF_MARK" -j RETURN
        ipt6 -t mangle -A "$WG_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        case "$EP_HOST" in
            *:*)
                ipt6 -t mangle -A "$WG_CHAIN" -d "${EP_HOST}/128" -j RETURN
                ;;
        esac
        ipt6 -t mangle -A "$WG_CHAIN" -j MARK --set-mark "$WG_MARK"

        while ipt6 -t mangle -D OUTPUT -j "$WG_CHAIN" 2>/dev/null; do :; done
        ipt6 -t mangle -I OUTPUT 2 -j "$WG_CHAIN" 2>/dev/null || ipt6 -t mangle -A OUTPUT -j "$WG_CHAIN"
    fi

    echo "[ihateads-wg] WireGuard ${WG_IF} active (table=${WG_TABLE}, mtu=${MTU}, v4=${HAS_V4}, v6=${HAS_V6})."
}

show_status() {
    if ip link show dev "$WG_IF" >/dev/null 2>&1; then
        echo "status=active"
        ip addr show dev "$WG_IF"
        WG_BIN="$(find_wg_bin || true)"
        [ -n "$WG_BIN" ] && "$WG_BIN" show "$WG_IF" 2>/dev/null || true
        return 0
    else
        echo "status=inactive"
        return 1
    fi
}

case "${1:-status}" in
    start)
        start_wg
        ;;
    stop)
        stop_wg
        ;;
    reload)
        start_wg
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
        echo "Usage: $0 {start|stop|reload|status|check}" >&2
        exit 1
        ;;
esac
