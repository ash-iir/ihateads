#!/system/bin/sh
# IHateAds iptables / ip6tables traffic redirection manager
# Usage: iptables.sh {start|stop|reload|status}

DATA_DIR="/data/adb/ihateads"
CONFIG_FILE="${DATA_DIR}/config.json"

DNS_CHAIN="IHATEADS_DNS"
HTTP_CHAIN="IHATEADS_HTTP"
DOT_CHAIN="IHATEADS_DOT"
FW_CHAIN="IHATEADS_FW"
WG_IF="wg_ihateads"
DNS6M_CHAIN="IHATEADS_DNS6M"
DNS6T_CHAIN="IHATEADS_DNS6T"
# filter INPUT guard: the IPv6 DNS listener binds [::]:DNS6_PORT (needed for TPROXY),
# so drop anything that does not arrive on loopback (no open resolver on LAN/carrier).
DNS6IN_CHAIN="IHATEADS_DNS6IN"
DNS6_BLK_LEGACY="IHATEADS_DNS6_BLK"

TPROXY_MARK="0x1ad"
TPROXY_TABLE="197"
TPROXY_PREF="9999"

# Defaults (overridden by config.json if present)
ENABLED="true"
DNS_PORT="15353"
DNS6_PORT="15355"
HTTP_PORT="15354"
HTTPS_MITM_ENABLED="false"
HTTPS_UIDS=""
EXCLUDED_UIDS=""
GAMING_UIDS=""
FIREWALL_RULES=""
# Dedicated daemon GID bypassed to prevent redirect loops without bypassing netd (UID 0 / GID 0)
BYPASS_GID="${IHATEADS_BYPASS_GID:-19999}"

# Detect iptables wait flag support
IPT_WAIT=""
if iptables -w 5 -L -n >/dev/null 2>&1; then
    IPT_WAIT="-w 5"
fi

ipt4() {
    iptables $IPT_WAIT "$@"
}

ipt6() {
    ip6tables $IPT_WAIT "$@"
}

has_ip6_nat() {
    command -v ip6tables >/dev/null 2>&1 && ipt6 -t nat -L OUTPUT -n >/dev/null 2>&1
}

has_ip6_mangle() {
    command -v ip6tables >/dev/null 2>&1 && ipt6 -t mangle -L OUTPUT -n >/dev/null 2>&1
}

has_ip6_filter() {
    command -v ip6tables >/dev/null 2>&1 && ipt6 -t filter -L OUTPUT -n >/dev/null 2>&1
}

# Pure POSIX awk top-level JSON extractor (handles minified & pretty-printed JSON,
# ignores nested keys like filter_lists[*].enabled by tracking brace depth == 1).
json_get_top_scalar() {
    key="$1"
    [ -f "$CONFIG_FILE" ] || return 0
    awk -v target="$key" '
    BEGIN {
        depth = 0; in_str = 0; esc = 0;
        content = "";
    }
    { content = content $0 " "; }
    END {
        n = length(content);
        i = 1;
        while (i <= n) {
            c = substr(content, i, 1);
            if (in_str) {
                if (esc) { esc = 0; }
                else if (c == "\\") { esc = 1; }
                else if (c == "\"") { in_str = 0; }
                i++;
                continue;
            }
            if (c == "\"") {
                j = i + 1;
                s = "";
                while (j <= n) {
                    cj = substr(content, j, 1);
                    if (cj == "\\") { j += 2; continue; }
                    if (cj == "\"") { break; }
                    s = s cj;
                    j++;
                }
                i = j + 1;
                if (depth == 1 && s == target) {
                    while (i <= n && substr(content, i, 1) ~ /[ \t\r\n]/) i++;
                    if (substr(content, i, 1) == ":") {
                        i++;
                        while (i <= n && substr(content, i, 1) ~ /[ \t\r\n]/) i++;
                        val = "";
                        while (i <= n && substr(content, i, 1) ~ /[A-Za-z0-9_.-]/) {
                            val = val substr(content, i, 1);
                            i++;
                        }
                        print val;
                        exit 0;
                    }
                }
                continue;
            }
            if (c == "{") depth++;
            else if (c == "}") depth--;
            i++;
        }
    }' "$CONFIG_FILE" 2>/dev/null
}

# Strip "userscripts":[...] from single-line JSON so embedded JS/strings cannot shadow top-level keys.
json_strip_userscripts() {
    [ -f "$CONFIG_FILE" ] || return 0
    tr -d '\r\n' < "$CONFIG_FILE" | awk '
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

json_get_uint_array() {
    key="$1"
    [ -f "$CONFIG_FILE" ] || return 0
    json_strip_userscripts \
        | sed -n 's/.*"'"$key"'"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' \
        | tr ',' ' ' \
        | tr -cd '0-9 '
}

# Extract firewall_rules array objects as lines: "<uid> <block_wifi> <block_mobile>"
json_get_firewall_rules() {
    [ -f "$CONFIG_FILE" ] || return 0
    json_strip_userscripts | awk '
    { content = content $0 " "; }
    END {
        if (!match(content, /"firewall_rules"[[:space:]]*:[[:space:]]*\[/)) exit 0;
        rest = substr(content, RSTART + RLENGTH);
        end_idx = index(rest, "]");
        if (end_idx == 0) exit 0;
        arr = substr(rest, 1, end_idx - 1);
        while (match(arr, /\{[^}]*\}/)) {
            obj = substr(arr, RSTART, RLENGTH);
            arr = substr(arr, RSTART + RLENGTH);
            uid = ""; bw = "false"; bm = "false";
            if (match(obj, /"uid"[[:space:]]*:[[:space:]]*[0-9]+/)) {
                u = substr(obj, RSTART, RLENGTH);
                sub(/.*:[[:space:]]*/, "", u);
                uid = u;
            }
            if (match(obj, /"block_wifi"[[:space:]]*:[[:space:]]*true/)) bw = "true";
            if (match(obj, /"block_mobile"[[:space:]]*:[[:space:]]*true/)) bm = "true";
            if (uid != "" && (bw == "true" || bm == "true")) {
                print uid " " bw " " bm;
            }
        }
    }' 2>/dev/null
}

# Extract enabled SNI proxy rule UIDs from "sni_proxy_rules":[...]
json_get_sni_proxy_uids() {
    [ -f "$CONFIG_FILE" ] || return 0
    json_strip_userscripts | awk '
    { content = content $0 " "; }
    END {
        if (!match(content, /"sni_proxy_rules"[[:space:]]*:[[:space:]]*\[/)) exit 0;
        rest = substr(content, RSTART + RLENGTH);
        depth = 1; in_str = 0; esc = 0; n = length(rest); end_pos = n;
        for (i = 1; i <= n; i++) {
            c = substr(rest, i, 1);
            if (in_str) {
                if (esc) esc = 0;
                else if (c == "\\") esc = 1;
                else if (c == "\"") in_str = 0;
            } else {
                if (c == "\"") in_str = 1;
                else if (c == "[") depth++;
                else if (c == "]") {
                    depth--;
                    if (depth == 0) { end_pos = i; break; }
                }
            }
        }
        arr = substr(rest, 1, end_pos - 1);
        while (match(arr, /\{[^}]*\}/)) {
            obj = substr(arr, RSTART, RLENGTH);
            arr = substr(arr, RSTART + RLENGTH);
            if (match(obj, /"enabled"[[:space:]]*:[[:space:]]*false/)) continue;
            if (match(obj, /"uids"[[:space:]]*:[[:space:]]*\[[^\]]*\]/)) {
                u = substr(obj, RSTART, RLENGTH);
                sub(/.*\[/, "", u);
                sub(/\].*/, "", u);
                gsub(/[^0-9]+/, " ", u);
                out = out " " u;
            }
        }
        print out;
    }' 2>/dev/null
}

load_config() {
    if [ -f "$CONFIG_FILE" ]; then
        val="$(json_get_top_scalar enabled)"
        [ -n "$val" ] && ENABLED="$val"

        val="$(json_get_top_scalar dns_port)"
        [ -n "$val" ] && DNS_PORT="$val"

        val="$(json_get_top_scalar dns6_port)"
        [ -n "$val" ] && DNS6_PORT="$val"

        val="$(json_get_top_scalar http_port)"
        [ -n "$val" ] && HTTP_PORT="$val"

        val="$(json_get_top_scalar https_mitm_enabled)"
        [ -n "$val" ] && HTTPS_MITM_ENABLED="$val"

        HTTPS_UIDS="$(json_get_uint_array https_uids)"
        SNI_PROXY_UIDS="$(json_get_sni_proxy_uids)"
        EXCLUDED_UIDS="$(json_get_uint_array excluded_uids)"
        GAMING_UIDS="$(json_get_uint_array gaming_uids)"
        FIREWALL_RULES="$(json_get_firewall_rules)"
    fi
}

# Helper to add RETURN rules for all excluded_uids in a chain
add_excluded_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    for uid in $EXCLUDED_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -m owner --uid-owner "$uid" -j RETURN
    done
}

# Helper to add RETURN rules for all gaming_uids (skip HTTPS MITM / QUIC reject)
add_gaming_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    for uid in $GAMING_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -m owner --uid-owner "$uid" -j RETURN
    done
}

# Remove all jumps from hook (default OUTPUT) to a chain, flush, and delete cleanly
cleanup_chain() {
    cmd="$1"
    table="$2"
    chain="$3"
    hook="${4:-OUTPUT}"

    while $cmd -t "$table" -D "$hook" -j "$chain" 2>/dev/null; do
        :
    done
    $cmd -t "$table" -F "$chain" 2>/dev/null || true
    $cmd -t "$table" -X "$chain" 2>/dev/null || true
}

stop_rules() {
    # IPv4 teardown
    cleanup_chain ipt4 nat "$DNS_CHAIN" OUTPUT
    cleanup_chain ipt4 nat "$HTTP_CHAIN" OUTPUT
    cleanup_chain ipt4 filter "$HTTP_CHAIN" OUTPUT
    cleanup_chain ipt4 filter "$DOT_CHAIN" OUTPUT
    cleanup_chain ipt4 filter "$FW_CHAIN" OUTPUT

    # IPv6 teardown (including mangle TPROXY + legacy DNS6_BLK cleanup)
    if command -v ip6tables >/dev/null 2>&1; then
        cleanup_chain ipt6 nat "$DNS_CHAIN" OUTPUT
        cleanup_chain ipt6 nat "$HTTP_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$HTTP_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$DOT_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$FW_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$DNS6_BLK_LEGACY" OUTPUT
        cleanup_chain ipt6 mangle "$DNS6M_CHAIN" OUTPUT
        cleanup_chain ipt6 mangle "$DNS6T_CHAIN" PREROUTING
        cleanup_chain ipt6 filter "$DNS6IN_CHAIN" INPUT
    fi

    # IPv6 policy routing teardown
    if command -v ip >/dev/null 2>&1; then
        while ip -6 rule del pref "$TPROXY_PREF" 2>/dev/null; do :; done
        ip -6 route flush table "$TPROXY_TABLE" 2>/dev/null || true
        # Clean up legacy route from table 97 (Android local_network) without flushing table 97
        ip -6 route del local ::/0 dev lo table 97 2>/dev/null || true
    fi
}

start_input_guard_v6() {
    has_ip6_filter || return 0
    ipt6 -t filter -N "$DNS6IN_CHAIN" 2>/dev/null || true
    ipt6 -t filter -F "$DNS6IN_CHAIN"
    # TPROXY'd and REDIRECTed DNS is delivered through lo, so it still reaches the daemon.
    ipt6 -t filter -A "$DNS6IN_CHAIN" -i lo -j RETURN
    ipt6 -t filter -A "$DNS6IN_CHAIN" -p udp --dport "$DNS6_PORT" -j DROP
    ipt6 -t filter -A "$DNS6IN_CHAIN" -p tcp --dport "$DNS6_PORT" -j DROP
    while ipt6 -t filter -D INPUT -j "$DNS6IN_CHAIN" 2>/dev/null; do :; done
    ipt6 -t filter -I INPUT 1 -j "$DNS6IN_CHAIN"
}

start_dns_v4() {
    ipt4 -t nat -N "$DNS_CHAIN" 2>/dev/null || true
    ipt4 -t nat -F "$DNS_CHAIN"

    # Bypass loopback to prevent redirect loops
    ipt4 -t nat -A "$DNS_CHAIN" -o lo -j RETURN
    ipt4 -t nat -A "$DNS_CHAIN" -d 127.0.0.0/8 -j RETURN

    # Bypass ihateadsd daemon GID (19999) so netd (UID 0 / GID 0) IS intercepted
    ipt4 -t nat -A "$DNS_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns ipt4 nat "$DNS_CHAIN"

    # Redirect UDP & TCP DNS (port 53) to ihateadsd IPv4 DNS port
    ipt4 -t nat -A "$DNS_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    ipt4 -t nat -A "$DNS_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"

    # Attach chain to OUTPUT (ensure no duplicate jumps)
    while ipt4 -t nat -D OUTPUT -j "$DNS_CHAIN" 2>/dev/null; do :; done
    ipt4 -t nat -I OUTPUT 1 -j "$DNS_CHAIN"
}

start_dns_v6() {
    if has_ip6_nat; then
        ipt6 -t nat -N "$DNS_CHAIN" 2>/dev/null || true
        ipt6 -t nat -F "$DNS_CHAIN"

        # Bypass loopback
        ipt6 -t nat -A "$DNS_CHAIN" -o lo -j RETURN
        ipt6 -t nat -A "$DNS_CHAIN" -d ::1/128 -j RETURN

        # Bypass ihateadsd daemon GID (19999)
        ipt6 -t nat -A "$DNS_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns ipt6 nat "$DNS_CHAIN"

        # Redirect UDP & TCP DNS (port 53) to ihateadsd IPv6 DNS port
        ipt6 -t nat -A "$DNS_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports "$DNS6_PORT"
        ipt6 -t nat -A "$DNS_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS6_PORT"

        while ipt6 -t nat -D OUTPUT -j "$DNS_CHAIN" 2>/dev/null; do :; done
        ipt6 -t nat -I OUTPUT 1 -j "$DNS_CHAIN"
    elif has_ip6_mangle; then
        # Kernel lacks ip6table_nat: use ip6tables -t mangle + TPROXY + policy routing
        # so IPv6-only carrier DNS (e.g. 5G) is transparently intercepted by ihateadsd:[::1]:15355
        ipt6 -t mangle -N "$DNS6M_CHAIN" 2>/dev/null || true
        ipt6 -t mangle -F "$DNS6M_CHAIN"
        ipt6 -t mangle -A "$DNS6M_CHAIN" -o lo -j RETURN
        ipt6 -t mangle -A "$DNS6M_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t mangle -A "$DNS6M_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns ipt6 mangle "$DNS6M_CHAIN"
        ipt6 -t mangle -A "$DNS6M_CHAIN" -p udp --dport 53 -j MARK --set-mark "$TPROXY_MARK"
        # TCP 53 too: ihateadsd binds its TCP IPv6 listener with IPV6_TRANSPARENT, so TPROXY TCP works
        ipt6 -t mangle -A "$DNS6M_CHAIN" -p tcp --dport 53 -j MARK --set-mark "$TPROXY_MARK"

        while ipt6 -t mangle -D OUTPUT -j "$DNS6M_CHAIN" 2>/dev/null; do :; done
        ipt6 -t mangle -I OUTPUT 1 -j "$DNS6M_CHAIN"

        # Route marked IPv6 DNS packets to loopback for PREROUTING TPROXY delivery
        while ip -6 rule del pref "$TPROXY_PREF" 2>/dev/null; do :; done
        ip -6 rule add fwmark "$TPROXY_MARK" lookup "$TPROXY_TABLE" pref "$TPROXY_PREF"
        ip -6 route replace local ::/0 dev lo table "$TPROXY_TABLE"

        ipt6 -t mangle -N "$DNS6T_CHAIN" 2>/dev/null || true
        ipt6 -t mangle -F "$DNS6T_CHAIN"
        ipt6 -t mangle -A "$DNS6T_CHAIN" -p udp --dport 53 -m mark --mark "$TPROXY_MARK" \
            -j TPROXY --on-port "$DNS6_PORT" --tproxy-mark "$TPROXY_MARK"
        ipt6 -t mangle -A "$DNS6T_CHAIN" -p tcp --dport 53 -m mark --mark "$TPROXY_MARK" \
            -j TPROXY --on-port "$DNS6_PORT" --tproxy-mark "$TPROXY_MARK"

        while ipt6 -t mangle -D PREROUTING -j "$DNS6T_CHAIN" 2>/dev/null; do :; done
        ipt6 -t mangle -I PREROUTING 1 -j "$DNS6T_CHAIN"
    else
        echo "[ihateads-iptables] WARNING: kernel has neither ip6table_nat nor ip6table_mangle; IPv6 (5G) DNS traffic will NOT be filtered." >&2
    fi
}

# Block TCP & UDP port 853 (DoT / DoQ) so Android opportunistic Private DNS
# falls back cleanly to port 53 -> ihateadsd DoH/DoT upstream.
start_dot_block() {
    # IPv4 filter
    ipt4 -t filter -N "$DOT_CHAIN" 2>/dev/null || true
    ipt4 -t filter -F "$DOT_CHAIN"
    ipt4 -t filter -A "$DOT_CHAIN" -o lo -j RETURN
    ipt4 -t filter -A "$DOT_CHAIN" -d 127.0.0.0/8 -j RETURN
    ipt4 -t filter -A "$DOT_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns ipt4 filter "$DOT_CHAIN"
    ipt4 -t filter -A "$DOT_CHAIN" -p tcp --dport 853 -j REJECT --reject-with tcp-reset
    ipt4 -t filter -A "$DOT_CHAIN" -p udp --dport 853 -j REJECT

    while ipt4 -t filter -D OUTPUT -j "$DOT_CHAIN" 2>/dev/null; do :; done
    ipt4 -t filter -I OUTPUT 1 -j "$DOT_CHAIN"

    # IPv6 filter
    if has_ip6_filter; then
        ipt6 -t filter -N "$DOT_CHAIN" 2>/dev/null || true
        ipt6 -t filter -F "$DOT_CHAIN"
        ipt6 -t filter -A "$DOT_CHAIN" -o lo -j RETURN
        ipt6 -t filter -A "$DOT_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t filter -A "$DOT_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns ipt6 filter "$DOT_CHAIN"
        ipt6 -t filter -A "$DOT_CHAIN" -p tcp --dport 853 -j REJECT --reject-with tcp-reset
        ipt6 -t filter -A "$DOT_CHAIN" -p udp --dport 853 -j REJECT

        while ipt6 -t filter -D OUTPUT -j "$DOT_CHAIN" 2>/dev/null; do :; done
        ipt6 -t filter -I OUTPUT 1 -j "$DOT_CHAIN"
    fi
}

start_http_mitm() {
    TARGET_UIDS=""
    [ "$HTTPS_MITM_ENABLED" = "true" ] && TARGET_UIDS="$HTTPS_UIDS"
    [ -n "$(echo "$SNI_PROXY_UIDS" | tr -d ' ')" ] && TARGET_UIDS="$TARGET_UIDS $SNI_PROXY_UIDS"
    TARGET_UIDS="$(echo "$TARGET_UIDS" | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -u | tr '\n' ' ')"
    [ -n "$(echo "$TARGET_UIDS" | tr -d ' ')" ] || return 0

    # --- IPv4 HTTP/HTTPS TCP redirect (nat table) ---
    ipt4 -t nat -N "$HTTP_CHAIN" 2>/dev/null || true
    ipt4 -t nat -F "$HTTP_CHAIN"
    ipt4 -t nat -A "$HTTP_CHAIN" -o lo -j RETURN
    ipt4 -t nat -A "$HTTP_CHAIN" -d 127.0.0.0/8 -j RETURN
    ipt4 -t nat -A "$HTTP_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns ipt4 nat "$HTTP_CHAIN"
    add_gaming_returns ipt4 nat "$HTTP_CHAIN"

    # --- IPv4 QUIC UDP/443 reject (filter table) ---
    ipt4 -t filter -N "$HTTP_CHAIN" 2>/dev/null || true
    ipt4 -t filter -F "$HTTP_CHAIN"
    ipt4 -t filter -A "$HTTP_CHAIN" -o lo -j RETURN
    ipt4 -t filter -A "$HTTP_CHAIN" -d 127.0.0.0/8 -j RETURN
    ipt4 -t filter -A "$HTTP_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns ipt4 filter "$HTTP_CHAIN"
    add_gaming_returns ipt4 filter "$HTTP_CHAIN"

    for uid in $TARGET_UIDS; do
        case "$uid" in
            ''|*[!0-9]*) continue ;;
        esac
        [ "$uid" = "0" ] && continue
        ipt4 -t nat -A "$HTTP_CHAIN" -p tcp --dport 80 -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
        ipt4 -t nat -A "$HTTP_CHAIN" -p tcp --dport 443 -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
        ipt4 -t filter -A "$HTTP_CHAIN" -p udp --dport 443 -m owner --uid-owner "$uid" -j REJECT
    done

    while ipt4 -t nat -D OUTPUT -j "$HTTP_CHAIN" 2>/dev/null; do :; done
    ipt4 -t nat -I OUTPUT 2 -j "$HTTP_CHAIN" 2>/dev/null || ipt4 -t nat -A OUTPUT -j "$HTTP_CHAIN"

    while ipt4 -t filter -D OUTPUT -j "$HTTP_CHAIN" 2>/dev/null; do :; done
    ipt4 -t filter -I OUTPUT 1 -j "$HTTP_CHAIN"

    # --- IPv6 HTTP/HTTPS TCP redirect (nat table) ---
    if has_ip6_nat; then
        ipt6 -t nat -N "$HTTP_CHAIN" 2>/dev/null || true
        ipt6 -t nat -F "$HTTP_CHAIN"
        ipt6 -t nat -A "$HTTP_CHAIN" -o lo -j RETURN
        ipt6 -t nat -A "$HTTP_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t nat -A "$HTTP_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns ipt6 nat "$HTTP_CHAIN"
        add_gaming_returns ipt6 nat "$HTTP_CHAIN"
        for uid in $TARGET_UIDS; do
            case "$uid" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$uid" = "0" ] && continue
            ipt6 -t nat -A "$HTTP_CHAIN" -p tcp --dport 80 -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
            ipt6 -t nat -A "$HTTP_CHAIN" -p tcp --dport 443 -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
        done
        while ipt6 -t nat -D OUTPUT -j "$HTTP_CHAIN" 2>/dev/null; do :; done
        ipt6 -t nat -I OUTPUT 2 -j "$HTTP_CHAIN" 2>/dev/null || ipt6 -t nat -A OUTPUT -j "$HTTP_CHAIN"
    fi

    # --- IPv6 QUIC UDP/443 reject (+ IPv6 TCP 80/443 Happy Eyeballs fallback when no ip6table_nat) ---
    if has_ip6_filter; then
        IP6_HAS_NAT=0
        has_ip6_nat && IP6_HAS_NAT=1
        ipt6 -t filter -N "$HTTP_CHAIN" 2>/dev/null || true
        ipt6 -t filter -F "$HTTP_CHAIN"
        ipt6 -t filter -A "$HTTP_CHAIN" -o lo -j RETURN
        ipt6 -t filter -A "$HTTP_CHAIN" -d ::1/128 -j RETURN
        ipt6 -t filter -A "$HTTP_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns ipt6 filter "$HTTP_CHAIN"
        add_gaming_returns ipt6 filter "$HTTP_CHAIN"
        for uid in $TARGET_UIDS; do
            case "$uid" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$uid" = "0" ] && continue
            ipt6 -t filter -A "$HTTP_CHAIN" -p udp --dport 443 -m owner --uid-owner "$uid" -j REJECT
            if [ "$IP6_HAS_NAT" -eq 0 ]; then
                ipt6 -t filter -A "$HTTP_CHAIN" -p tcp --dport 80 -m owner --uid-owner "$uid" -j REJECT --reject-with tcp-reset
                ipt6 -t filter -A "$HTTP_CHAIN" -p tcp --dport 443 -m owner --uid-owner "$uid" -j REJECT --reject-with tcp-reset
            fi
        done
        while ipt6 -t filter -D OUTPUT -j "$HTTP_CHAIN" 2>/dev/null; do :; done
        ipt6 -t filter -I OUTPUT 1 -j "$HTTP_CHAIN"
    fi
}

# Detect whether the active underlying internet interface is Wi-Fi or Mobile
# so IHATEADS_FW can also block wg_ihateads when WireGuard is active.
get_active_net_type() {
    tbl="$(ip rule show 2>/dev/null | awk '/fwmark 0x0\/0xffff .*lookup / && $NF != "unreachable" && $NF != "local_network" && $NF != "198" { t=$NF } END { if (t != "") print t }')"
    dev=""
    if [ -n "$tbl" ]; then
        dev="$(ip route show table "$tbl" 2>/dev/null | awk '/^default /{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
    if [ -z "$dev" ]; then
        dev="$(ip route show table all 2>/dev/null | awk '/^default via .* dev (wlan|rmnet|ccmni)/{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
    case "$dev" in
        wlan*) echo "wifi" ;;
        rmnet*|ccmni*) echo "mobile" ;;
        *) echo "unknown" ;;
    esac
}

# Per-App Firewall (block Wi-Fi and/or Mobile data by UID in filter OUTPUT)
apply_fw_chain() {
    cmd="$1"
    lo_net="$2"
    active_net="$(get_active_net_type)"
    $cmd -t filter -N "$FW_CHAIN" 2>/dev/null || true
    $cmd -t filter -F "$FW_CHAIN"
    $cmd -t filter -A "$FW_CHAIN" -o lo -j RETURN
    $cmd -t filter -A "$FW_CHAIN" -d "$lo_net" -j RETURN
    $cmd -t filter -A "$FW_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN

    printf '%s\n' "$FIREWALL_RULES" | while IFS=' ' read -r uid bw bm; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        [ "$uid" = "0" ] && continue
        if [ "$bw" = "true" ]; then
            for ifc in wlan+ v4-wlan+ p2p+; do
                $cmd -t filter -A "$FW_CHAIN" -o "$ifc" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                $cmd -t filter -A "$FW_CHAIN" -o "$ifc" -m owner --uid-owner "$uid" -j REJECT
            done
        fi
        if [ "$bm" = "true" ]; then
            # v4-rmnet+/v4-ccmni+ = 464xlat (clat) on IPv6-only carriers; seth_lte+/sipa_eth+ = Unisoc; r_rmnet+ = rev rmnet
            for ifc in rmnet+ ccmni+ v4-rmnet+ v4-ccmni+ r_rmnet+ seth_lte+ sipa_eth+; do
                $cmd -t filter -A "$FW_CHAIN" -o "$ifc" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                $cmd -t filter -A "$FW_CHAIN" -o "$ifc" -m owner --uid-owner "$uid" -j REJECT
            done
        fi
        # Prevent bypassing Per-App Firewall over WireGuard (wg_ihateads)
        if { [ "$bw" = "true" ] && [ "$bm" = "true" ]; } || \
           { [ "$bw" = "true" ] && [ "$active_net" = "wifi" ]; } || \
           { [ "$bm" = "true" ] && [ "$active_net" = "mobile" ]; }; then
            $cmd -t filter -A "$FW_CHAIN" -o "$WG_IF" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
            $cmd -t filter -A "$FW_CHAIN" -o "$WG_IF" -m owner --uid-owner "$uid" -j REJECT
        fi
    done

    while $cmd -t filter -D OUTPUT -j "$FW_CHAIN" 2>/dev/null; do :; done
    $cmd -t filter -I OUTPUT 1 -j "$FW_CHAIN"
}

start_firewall() {
    [ -n "$FIREWALL_RULES" ] || return 0
    apply_fw_chain ipt4 "127.0.0.0/8"
    if has_ip6_filter; then
        apply_fw_chain ipt6 "::1/128"
    fi
}

start_rules() {
    load_config
    stop_rules

    # Always guard the IPv6 listener while the daemon runs, even with protection off.
    start_input_guard_v6

    if [ "$ENABLED" != "true" ]; then
        echo "[ihateads-iptables] Protection disabled in config.json; rules cleared."
        return 0
    fi

    start_dns_v4
    start_dns_v6
    start_dot_block
    start_http_mitm
    start_firewall
    echo "[ihateads-iptables] Rules applied (dns4=${DNS_PORT}, dns6=${DNS6_PORT}, http=${HTTP_PORT}, mitm=${HTTPS_MITM_ENABLED}, bypass_gid=${BYPASS_GID})."
}

show_status() {
    echo "=== IHateAds IPv4 NAT (${DNS_CHAIN}) ==="
    ipt4 -t nat -L "$DNS_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 FILTER (${DOT_CHAIN} DoT/DoQ 853 reject) ==="
    ipt4 -t filter -L "$DOT_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 FILTER (${FW_CHAIN} Per-App Firewall) ==="
    ipt4 -t filter -L "$FW_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 NAT (${HTTP_CHAIN}) ==="
    ipt4 -t nat -L "$HTTP_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 FILTER (${HTTP_CHAIN} QUIC reject) ==="
    ipt4 -t filter -L "$HTTP_CHAIN" -n -v 2>/dev/null || echo "(inactive)"

    if command -v ip6tables >/dev/null 2>&1; then
        echo "=== IHateAds IPv6 NAT (${DNS_CHAIN}) ==="
        ipt6 -t nat -L "$DNS_CHAIN" -n -v 2>/dev/null || echo "(inactive / no ip6table_nat)"
        echo "=== IHateAds IPv6 MANGLE OUTPUT (${DNS6M_CHAIN} mark) ==="
        ipt6 -t mangle -L "$DNS6M_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 MANGLE PREROUTING (${DNS6T_CHAIN} TPROXY) ==="
        ipt6 -t mangle -L "$DNS6T_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 FILTER INPUT (${DNS6IN_CHAIN} non-lo DNS drop) ==="
        ipt6 -t filter -L "$DNS6IN_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 FILTER (${DOT_CHAIN} DoT/DoQ 853 reject) ==="
        ipt6 -t filter -L "$DOT_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 NAT (${HTTP_CHAIN}) ==="
        ipt6 -t nat -L "$HTTP_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 FILTER (${HTTP_CHAIN} QUIC reject) ==="
        ipt6 -t filter -L "$HTTP_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    fi
}

# Serialize concurrent runs (watchdog, config reload, service.sh, daemon shutdown,
# uninstall). Without this, a stop interleaved with a start can leave a chain with no
# OUTPUT jump (filtering silently off) or a jump to a half-built chain.
LOCK_DIR="/dev/.ihateads_ipt.lock"
acquire_lock() {
    n=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        # Break a lock left by a killed run (older than 60 s)
        if [ -n "$(find "$LOCK_DIR" -maxdepth 0 -mmin +1 2>/dev/null)" ]; then
            rmdir "$LOCK_DIR" 2>/dev/null
            continue
        fi
        n=$((n + 1))
        [ "$n" -ge 60 ] && { echo "[ihateads-iptables] WARNING: lock busy for 30s, continuing" >&2; return 0; }
        sleep 0.5 2>/dev/null || sleep 1
    done
    trap 'rmdir "$LOCK_DIR" 2>/dev/null' EXIT
    trap 'rmdir "$LOCK_DIR" 2>/dev/null; exit 1' INT TERM
}

case "${1:-status}" in
    start|stop|reload) acquire_lock ;;
esac

case "${1:-status}" in
    start)
        start_rules
        ;;
    stop)
        stop_rules
        echo "[ihateads-iptables] Rules stopped and flushed."
        ;;
    reload)
        start_rules
        ;;
    status)
        show_status
        ;;
    *)
        echo "Usage: $0 {start|stop|reload|status}" >&2
        exit 1
        ;;
esac
