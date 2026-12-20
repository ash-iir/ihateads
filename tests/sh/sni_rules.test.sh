#!/bin/sh
# Off-device checks for the opt-in SNI check redirect (sni_block) iptables.sh generates:
# which app connections reach the SNI check listener, which never do (root / system UIDs incl.
# other users' system UIDs, the daemon's GID, Bypass / Gaming / DNS-direct lists, firewalled
# apps, apps the HTTPS filter handles), the fail-open cases (no verified listener, setting off,
# WireGuard include mode / route_https off), the QUIC fallback and the teardown.
# iptables / ip6tables / ip are stubbed: rules are only recorded, then a small evaluator walks
# a chain for a test packet to a public address, first match wins, like the kernel.
# Run: sh tests/sh/sni_rules.test.sh  (also with bash / busybox sh); nothing on the host changes.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IPT="$ROOT/module/scripts/iptables.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_sni_test.$$")"
mkdir -p "$T/stub" "$T/data" "$T/run"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
for tool in iptables ip6tables; do
    printf '#!/bin/sh\nexit 1\n' > "$T/stub/$tool"
    chmod 0755 "$T/stub/$tool"
done
# `ip link show dev wg_ihateads` succeeds only when $T/wg_up exists.
printf '#!/bin/sh\ncase "$*" in *"link show dev wg_ihateads"*) [ -e "%s/wg_up" ] && exit 0 ;; esac\nexit 1\n' "$T" > "$T/stub/ip"
chmod 0755 "$T/stub/ip"
export PATH="$T/stub:$PATH"
RULES="$T/rules"
STATE="$T/state"

# cfg <json>: write config.json
cfg() { printf '%s' "$1" > "$T/data/config.json"; }

# run <listeners "4 6"|"4"|""> <shell code>: source iptables.sh in lib mode with stubs and run
# the code after load_config + compute_desired; records rules to $RULES, flags to $STATE.
run() {
    : > "$RULES"
    IHATEADS_IPT_LIB=1 IHATEADS_DATA_DIR="$T/data" IHATEADS_RUN_DIR="$T/run" RULES="$RULES" \
        STATE="$STATE" LISTEN="$1" sh -c '
        . "$1"
        list_user_ids() { echo 0; echo 10; }
        collect_daemon_sockets() { DAEMON_ALIVE=1; SOCK_INODES=" "; }
        # listeners: DNS always, HTTPS proxy on 15354 (v4 + v6), SNI check per $LISTEN
        listener_up() {
            case "$2" in
                15353|15355|15354) return 0 ;;
                15356) case "$1" in
                           */tcp6) case " $LISTEN " in *" 6 "*) return 0 ;; esac ;;
                           */tcp) case " $LISTEN " in *" 4 "*) return 0 ;; esac ;;
                       esac
                       return 1 ;;
            esac
            return 1
        }
        private_dns_mode() { echo off; }
        private_dns_server_ips() { PDNS_IPS4=""; PDNS_IPS6=""; PDNS_SPEC=""; }
        ca_in_trust_store() { return 0; }
        has_ip6_nat() { return 0; }
        has_ip6_filter() { return 0; }
        has_ip6_mangle() { return 0; }
        rec() { _f="$1"; shift; _t=filter; [ "$1" = "-t" ] && _t="$2"
            case " $* " in *" -F "*|*" -C "*|*" -L "*|*" -S "*) return 1 ;; esac
            echo "$_f $_t $*" >> "$RULES"
            case " $* " in *" -D "*) return 1 ;; esac
            return 0; }
        ipt4() { rec v4 "$@"; }
        ipt6() { rec v6 "$@"; }
        load_config
        compute_desired
        echo "W_SNI4=$W_SNI4 W_SNI6=$W_SNI6 W_QUIC=$W_QUIC W_HTTP4=$W_HTTP4 GATE=$SNI_GATE" > "$STATE"
        eval "$2"
    ' sh "$IPT" "$2" 2>/dev/null
}

# verdict <family> <table> <chain> <uid> <gid> <proto> <dport>: what the chain does with a new
# packet of that owner to a public address (not lo, not LAN, not a VPN interface).
verdict() {
    awk -v fam="$1" -v tbl="$2" -v ch="$3" -v uid="$4" -v gid="$5" -v proto="$6" -v dport="$7" '
    function in_range(v, spec,   p) {
        if (index(spec, "-") > 0) { split(spec, p, "-"); return (v + 0 >= p[1] + 0 && v + 0 <= p[2] + 0) }
        return (v + 0 == spec + 0)
    }
    $1 != fam || $2 != tbl { next }
    {
        a = 0; for (i = 3; i <= NF; i++) if ($i == "-A") { a = i; break }
        if (a == 0 || $(a + 1) != ch) next
        ok = 1; tgt = ""
        for (i = a + 2; i <= NF; i++) {
            if ($i == "-o" || $i == "-d" || $i == "--mark") ok = 0
            else if ($i == "--gid-owner" && !in_range(gid, $(i + 1))) ok = 0
            else if ($i == "--uid-owner" && !in_range(uid, $(i + 1))) ok = 0
            else if ($i == "-p" && $(i + 1) != proto) ok = 0
            else if ($i == "--dport" && $(i + 1) != dport) ok = 0
            else if ($i == "-j") tgt = $(i + 1)
        }
        if (ok && tgt != "") { print tgt; found = 1; exit }
    }
    END { if (!found) print "NONE" }' "$RULES"
}
app() { verdict "$1" nat IHATEADS_SNI "$2" "$2" tcp "${3:-443}"; }
has() { if grep -q -- "$1" "$RULES"; then echo yes; else echo no; fi; }
flag() { sed -n "s/.*$1=\([^ ]*\).*/\1/p" "$STATE"; }

BASE='"enabled":true,"https_mitm_enabled":true,"https_uids":[10100],"excluded_uids":[10300],"gaming_uids":[10301],"dns_direct_uids":[10302],"firewall_rules":[{"uid":10303,"block_wifi":true,"block_mobile":false},{"uid":10304,"block_wifi":false,"block_mobile":false}]'

# --- on, v4 + v6 listeners, no WireGuard ---
rm -f "$T/wg_up"
cfg "{$BASE,\"sni_block\":true,\"proxy\":{\"enabled\":false,\"route_https\":true,\"vpn_mode\":\"exclude\"}}"
run "4 6" 'start_quic_block "$W_QUIC"; start_http_mitm "$W_HTTP4" "$W_HTTP6"; start_sni_block "$W_SNI4" "$W_SNI6"'
check "listener verified: v4 + v6 on" "$(flag W_SNI4)$(flag W_SNI6)" "11"
check "QUIC reject on for the SNI check" "$(flag W_QUIC)" "1"
for fam in v4 v6; do
    check "$fam app 443 -> SNI check" "$(app $fam 10200)" "REDIRECT"
    check "$fam app 80 -> SNI check" "$(app $fam 10200 80)" "REDIRECT"
    check "$fam app other port untouched" "$(app $fam 10200 8443)" "NONE"
    check "$fam app in work profile -> SNI check" "$(app $fam 1010200)" "REDIRECT"
    check "$fam root untouched" "$(app $fam 0)" "NONE"
    check "$fam system UID untouched" "$(app $fam 1000)" "NONE"
    check "$fam system UID of user 10 skipped" "$(app $fam 1001000)" "RETURN"
    check "$fam daemon GID skipped" "$(verdict $fam nat IHATEADS_SNI 0 19999 tcp 443)" "RETURN"
    check "$fam Bypass app skipped" "$(app $fam 10300)" "RETURN"
    check "$fam Bypass app (user 10) skipped" "$(app $fam 1010300)" "RETURN"
    check "$fam Gaming app skipped" "$(app $fam 10301)" "RETURN"
    check "$fam DNS-direct app skipped" "$(app $fam 10302)" "RETURN"
    check "$fam firewalled app skipped" "$(app $fam 10303)" "RETURN"
    check "$fam firewalled app (user 10) skipped" "$(app $fam 1010303)" "RETURN"
    check "$fam rule without a block not skipped" "$(app $fam 10304)" "REDIRECT"
    check "$fam HTTPS-filtered app keeps its own redirect" "$(app $fam 10100)" "RETURN"
    check "$fam HTTPS chain still redirects it" "$(verdict $fam nat IHATEADS_HTTP 10100 10100 tcp 443)" "REDIRECT"
done
check "redirect target port" "$(has 'IHATEADS_SNI -p tcp --dport 443 -m owner --uid-owner 10000-2147483646 -j REDIRECT --to-ports 15356')" "yes"
check "v4 loopback skipped" "$(has 'v4 nat -t nat -A IHATEADS_SNI -o lo -j RETURN')" "yes"
check "v4 LAN skipped" "$(has 'v4 nat -t nat -A IHATEADS_SNI -d 192.168.0.0/16 -j RETURN')" "yes"
check "v4 CGNAT skipped" "$(has 'v4 nat -t nat -A IHATEADS_SNI -d 100.64.0.0/10 -j RETURN')" "yes"
check "v6 ULA skipped" "$(has 'v6 nat -t nat -A IHATEADS_SNI -d fc00::/7 -j RETURN')" "yes"
check "VPN interfaces skipped" "$(has 'v4 nat -t nat -A IHATEADS_SNI -o tun+ -j RETURN')" "yes"
check "v4 hook" "$(has 'v4 nat -t nat -I OUTPUT 3 -j IHATEADS_SNI')" "yes"
check "v6 hook" "$(has 'v6 nat -t nat -I OUTPUT 3 -j IHATEADS_SNI')" "yes"
for fam in v4 v6; do
    check "$fam QUIC of app rejected" "$(verdict $fam filter IHATEADS_QUIC 10200 10200 udp 443)" "REJECT"
    check "$fam QUIC of DNS-direct app kept" "$(verdict $fam filter IHATEADS_QUIC 10302 10302 udp 443)" "RETURN"
    check "$fam QUIC of firewalled app kept" "$(verdict $fam filter IHATEADS_QUIC 10303 10303 udp 443)" "RETURN"
    check "$fam QUIC of user-10 system UID kept" "$(verdict $fam filter IHATEADS_QUIC 1001000 1001000 udp 443)" "RETURN"
    check "$fam QUIC of root kept" "$(verdict $fam filter IHATEADS_QUIC 0 0 udp 443)" "NONE"
done
check "QUIC to LAN kept" "$(has 'v4 filter -t filter -A IHATEADS_QUIC -d 192.168.0.0/16 -j RETURN')" "yes"

# HTTPS listener not verified: the browser is not redirected by IHATEADS_HTTP, so the SNI
# check takes it like any other app.
run "4 6" 'W_HTTP4=0; start_sni_block "$W_SNI4" "$W_SNI6"'
check "no HTTPS redirect: browser goes to the SNI check" "$(app v4 10100)" "REDIRECT"

# --- only the IPv4 listener: IPv6 untouched (never redirected to a closed port) ---
run "4" 'start_sni_block "$W_SNI4" "$W_SNI6"'
check "v4 only: flags" "$(flag W_SNI4)$(flag W_SNI6)" "10"
check "v4 only: v4 redirect" "$(app v4 10200)" "REDIRECT"
check "v4 only: no v6 rules" "$(has 'v6 nat -t nat -A IHATEADS_SNI')" "no"
check "v4 only: v6 chain removed" "$(has 'v6 nat -t nat -X IHATEADS_SNI')" "yes"

# --- listener not verified: nothing redirected, chains removed, no QUIC reject (fail open) ---
run "" 'start_quic_block "$W_QUIC"; start_sni_block "$W_SNI4" "$W_SNI6"'
check "no listener: off" "$(flag W_SNI4)$(flag W_QUIC)" "00"
check "no listener: no SNI rules" "$(has '-A IHATEADS_SNI')" "no"
check "no listener: no QUIC rules" "$(has '-A IHATEADS_QUIC')" "no"
check "no listener: v4 chain removed" "$(has 'v4 nat -t nat -X IHATEADS_SNI')" "yes"

# --- setting off (default): nothing, and no WireGuard lookup either ---
cfg "{$BASE}"
run "4 6" 'start_quic_block "$W_QUIC"; start_sni_block "$W_SNI4" "$W_SNI6"'
check "off: flags" "$(flag W_SNI4)$(flag W_QUIC)$(flag GATE)" "00n/a"
check "off: no SNI rules" "$(has '-A IHATEADS_SNI')" "no"
cfg "{\"enabled\":false,\"sni_block\":true,\"excluded_uids\":[10300]}"
run "4 6" 'start_sni_block "$W_SNI4" "$W_SNI6"'
check "protection disabled: off" "$(flag W_SNI4)" "0"

# --- Block DoH bypass on as well: the QUIC chain stays exactly as before (no extra returns) ---
cfg "{$BASE,\"sni_block\":true,\"block_doh_bypass\":true}"
run "4 6" 'start_quic_block "$W_QUIC"'
check "DoH block on: QUIC chain unchanged" "$(has 'IHATEADS_QUIC -d 192.168.0.0/16')$(verdict v4 filter IHATEADS_QUIC 10302 10302 udp 443)" "noREJECT"

# --- WireGuard tunnel up ---
touch "$T/wg_up"
cfg "{$BASE,\"sni_block\":true,\"proxy\":{\"enabled\":true,\"protocol\":\"wireguard\",\"route_https\":true,\"vpn_mode\":\"exclude\",\"vpn_include_uids\":[]}}"
run "4 6" 'start_sni_block "$W_SNI4" "$W_SNI6"'
check "WG exclude + route_https: on" "$(flag W_SNI4)$(flag GATE)" "1ok"
cfg "{$BASE,\"sni_block\":true,\"proxy\":{\"enabled\":true,\"protocol\":\"wireguard\",\"route_https\":false,\"vpn_mode\":\"exclude\"}}"
run "4 6" 'start_sni_block "$W_SNI4" "$W_SNI6"'
check "WG route_https off: paused" "$(flag W_SNI4)$(flag GATE)" "0wg"
check "WG route_https off: no SNI rules" "$(has '-A IHATEADS_SNI')" "no"
cfg "{$BASE,\"sni_block\":true,\"proxy\":{\"enabled\":true,\"protocol\":\"wireguard\",\"route_https\":true,\"vpn_mode\":\"include\",\"vpn_include_uids\":[10200]}}"
run "4 6" 'start_sni_block "$W_SNI4" "$W_SNI6"'
check "WG include mode: paused" "$(flag W_SNI4)$(flag GATE)" "0wg"
rm -f "$T/wg_up"
run "4 6" 'start_sni_block "$W_SNI4" "$W_SNI6"'
check "include mode saved but tunnel down: on" "$(flag W_SNI4)$(flag GATE)" "1ok"

# --- signature changes with the SNI state, so the 30 s sync re-applies ---
cfg "{$BASE,\"sni_block\":true}"
run "4 6" 'echo "$DESIRED_SIG" > "$STATE.sig"'
case "$(cat "$T/state.sig")" in *" sni=11 snig=ok "*) s=yes ;; *) s=no ;; esac
check "signature carries the SNI state" "$s" "yes"
cfg "{$BASE,\"sni_block\":true,\"sni_block_port\":16000}"
run "4 6" 'echo "$SNI_PORT" > "$STATE.port"'
check "port from config" "$(cat "$T/state.port")" "16000"

# --- stop removes the chain in both families ---
run "4 6" 'stop_rules'
check "stop: v4 chain removed" "$(has 'v4 nat -t nat -X IHATEADS_SNI')" "yes"
check "stop: v6 chain removed" "$(has 'v6 nat -t nat -X IHATEADS_SNI')" "yes"

if [ "$FAILED" -ne 0 ]; then
    echo "$FAILED check(s) failed"
    exit 1
fi
echo "all SNI check rule checks passed"
