#!/bin/sh
# Off-device checks for the WireGuard mark / block rules wireguard.sh generates (issue #27):
# the daemon's own traffic (GID 19999: upstream DNS, DoT, HTTPS it fetches) must take the same
# way out in vpn_mode=include as in exclude, decided by route_dns / route_https, for IPv4 and
# IPv6. iptables / ip6tables are stubbed: the rules are only recorded, then a small evaluator
# walks each chain for a test packet, first match wins, like the kernel.
# Run: sh tests/sh/wg_rules.test.sh  (also with bash / busybox sh); nothing on the host changes.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WG="$ROOT/module/scripts/wireguard.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_wg_test.$$")"
mkdir -p "$T/stub" "$T/data"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
for tool in iptables ip6tables ip; do
    printf '#!/bin/sh\nexit 1\n' > "$T/stub/$tool"
    chmod 0755 "$T/stub/$tool"
done
export PATH="$T/stub:$PATH"
RULES="$T/rules"

# gen <mode> <route_dns> <route_https> <has_v4> <has_v6>: rules for one config, one per line
# as "<family> <table> -A <chain> ...".
gen() {
    printf '{"enabled":true,"excluded_uids":[10300],"proxy":{"enabled":true,"protocol":"wireguard","route_dns":%s,"route_https":%s,"kill_switch":false,"vpn_mode":"%s","vpn_include_uids":[10189]}}' \
        "$2" "$3" "$1" > "$T/data/config.json"
    : > "$RULES"
    IHATEADS_WG_LIB=1 IHATEADS_DATA_DIR="$T/data" RULES="$RULES" sh -c '
        . "$1"
        list_user_ids() { echo 0; }
        # deletes / checks / lists find nothing (cleanup loops end), everything else succeeds
        rec() { _f="$1"; shift; _t=filter; [ "$1" = "-t" ] && _t="$2"
            case " $* " in *" -D "*|*" -F "*|*" -X "*|*" -C "*|*" -L "*|*" -S "*) return 1 ;; esac
            echo "$_f $_t $*" >> "$RULES"; return 0; }
        ipt4() { rec v4 "$@"; }
        ipt6() { rec v6 "$@"; }
        apply_firewall_rules "$2" "$3" "203.0.113.7"
    ' sh "$WG" "$4" "$5" 2>/dev/null
}

# verdict <family> <table> <chain> <gid> <uid> <proto> <dport>: what the chain does with a packet
# to a public address (not lo, no mark yet): MARK / RETURN / REJECT, or NONE (falls off the end).
verdict() {
    awk -v fam="$1" -v tbl="$2" -v ch="$3" -v gid="$4" -v uid="$5" -v proto="$6" -v dport="$7" '
    $1 != fam || $2 != tbl { next }
    {
        # the rule itself starts after "-t <table>"
        a = 0; for (i = 3; i <= NF; i++) if ($i == "-A") { a = i; break }
        if (a == 0 || $(a + 1) != ch) next
        ok = 1; tgt = ""
        for (i = a + 2; i <= NF; i++) {
            if ($i == "-o" || $i == "-d" || $i == "--mark") ok = 0
            else if ($i == "--gid-owner" && $(i + 1) != gid) ok = 0
            else if ($i == "--uid-owner" && $(i + 1) != uid) ok = 0
            else if ($i == "-p" && $(i + 1) != proto) ok = 0
            else if ($i == "--dport" && $(i + 1) != dport) ok = 0
            else if ($i == "-j") tgt = $(i + 1)
        }
        if (ok && tgt != "") { print tgt; found = 1; exit }
    }
    END { if (!found) print "NONE" }' "$RULES"
}

D=19999
# daemon packets: plain DNS, DoT, HTTPS (also DoH)
dmn() { echo "$(verdict "$1" "$2" "$3" $D 0 udp 53) $(verdict "$1" "$2" "$3" $D 0 tcp 853) $(verdict "$1" "$2" "$3" $D 0 tcp 443)"; }

for mode in exclude include; do
    # --- IPv4 (+ IPv6 block chain of a v4-only tunnel) ---
    gen "$mode" true true 1 0
    check "$mode v4 dns+https on: daemon DNS / DoT / HTTPS tunneled" "$(dmn v4 mangle IHATEADS_WG)" "MARK MARK MARK"
    check "$mode v6-block dns+https on: daemon non-DNS IPv6 refused" "$(dmn v6 filter IHATEADS_WG6_BLK)" "RETURN REJECT REJECT"
    gen "$mode" false true 1 0
    check "$mode v4 route_dns off: DNS direct, HTTPS tunneled" "$(dmn v4 mangle IHATEADS_WG)" "RETURN RETURN MARK"
    check "$mode v6-block route_dns off: DNS allowed, HTTPS refused" "$(dmn v6 filter IHATEADS_WG6_BLK)" "RETURN RETURN REJECT"
    gen "$mode" true false 1 0
    check "$mode v4 route_https off: DNS tunneled, HTTPS direct" "$(dmn v4 mangle IHATEADS_WG)" "MARK MARK RETURN"
    check "$mode v6-block route_https off: daemon allowed" "$(dmn v6 filter IHATEADS_WG6_BLK)" "RETURN RETURN RETURN"
    gen "$mode" false false 1 0
    check "$mode v4 both off: daemon direct" "$(dmn v4 mangle IHATEADS_WG)" "RETURN RETURN RETURN"
    check "$mode v6-block both off: daemon allowed" "$(dmn v6 filter IHATEADS_WG6_BLK)" "RETURN RETURN RETURN"

    # --- dual stack (IPv6 mangle; IPv6 port 53 always stays direct for the DNS TPROXY) ---
    gen "$mode" true true 1 1
    check "$mode v6 dns+https on: DoT / HTTPS tunneled" "$(dmn v6 mangle IHATEADS_WG)" "RETURN MARK MARK"
    check "$mode dual stack: no v6 block chain" "$(grep -c IHATEADS_WG6_BLK "$RULES")" "0"
    gen "$mode" false true 1 1
    check "$mode v6 route_dns off" "$(dmn v6 mangle IHATEADS_WG)" "RETURN RETURN MARK"
    gen "$mode" true false 1 1
    check "$mode v6 route_https off" "$(dmn v6 mangle IHATEADS_WG)" "RETURN MARK RETURN"
    gen "$mode" false false 1 1
    check "$mode v6 both off" "$(dmn v6 mangle IHATEADS_WG)" "RETURN RETURN RETURN"
done

# app UIDs keep their mode semantics (included / other / excluded app)
for fam in v4 v6; do
    gen include true true 1 1
    check "include $fam: included app tunneled" "$(verdict $fam mangle IHATEADS_WG 0 10189 tcp 443)" "MARK"
    check "include $fam: other app untouched" "$(verdict $fam mangle IHATEADS_WG 0 10200 tcp 443)" "NONE"
    gen exclude true true 1 1
    check "exclude $fam: other app tunneled" "$(verdict $fam mangle IHATEADS_WG 0 10200 tcp 443)" "MARK"
    check "exclude $fam: excluded app direct" "$(verdict $fam mangle IHATEADS_WG 0 10300 tcp 443)" "RETURN"
done
gen include true true 1 0
check "include v6-block: other app's IPv6 untouched" "$(verdict v6 filter IHATEADS_WG6_BLK 0 10200 tcp 443)" "NONE"
check "include v6-block: included app's IPv6 refused" "$(verdict v6 filter IHATEADS_WG6_BLK 0 10189 tcp 443)" "REJECT"

if [ "$FAILED" -ne 0 ]; then
    echo "$FAILED check(s) failed"
    exit 1
fi
echo "all WireGuard rule checks passed"
