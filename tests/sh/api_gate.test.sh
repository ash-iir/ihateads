#!/bin/sh
# Off-device checks for the local port gate (issue #28: WebUI API, DNS, HTTPS filtering, SNI check) iptables.sh generates: which
# local apps may open a connection to the API port (root / system / shell in every user, the
# daemon's GID, the root-manager apps in packages.list and apps with a live grant) and which get
# a TCP reset like a closed port; that only loopback TCP to the API port is touched; the
# configured api_port; grants (add, expiry, other users, bad input); the opt-out flag; the
# daemon-down case and the teardown.
# iptables / ip6tables / ip are stubbed: rules are only recorded, then a small evaluator walks
# the chain for a test packet, first match wins, like the kernel.
# Run: sh tests/sh/api_gate.test.sh  (also with bash / busybox sh); nothing on the host changes.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IPT="$ROOT/module/scripts/iptables.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_api_test.$$")"
mkdir -p "$T/stub" "$T/data" "$T/run"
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
STATE="$T/state"
PKGS="$T/packages.list"
cat > "$PKGS" <<'EOF'
me.weishu.kernelsu 10050 0 /data/user/0/me.weishu.kernelsu default:privapp:targetSdkVersion=34 3003
com.dergoogler.mmrl 10051 0 /data/user/0/com.dergoogler.mmrl default:targetSdkVersion=34 3003
com.android.chrome 10120 0 /data/user/0/com.android.chrome default:targetSdkVersion=34 3003
com.example.spy 10200 0 /data/user/0/com.example.spy default:targetSdkVersion=34 3003
EOF

cfg() { printf '%s' "$1" > "$T/data/config.json"; }

# run <daemon alive 1|0> <shell code>: source iptables.sh in lib mode with stubs and run the code
# after load_config + compute_desired; records rules to $RULES, flags to $STATE.
run() {
    : > "$RULES"
    IHATEADS_IPT_LIB=1 IHATEADS_DATA_DIR="$T/data" IHATEADS_RUN_DIR="$T/run" IHATEADS_PACKAGES_LIST="$PKGS" \
        RULES="$RULES" STATE="$STATE" ALIVE="$1" sh -c '
        . "$1"
        list_user_ids() { echo 0; echo 10; }
        collect_daemon_sockets() { DAEMON_ALIVE="$ALIVE"; SOCK_INODES=" "; }
        listener_up() { return 1; }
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
        echo "W_API=$W_API PORT=$API_PORT ALLOW=$(echo $API_ALLOW_UIDS | tr " " ",")" > "$STATE"
        eval "$2"
    ' sh "$IPT" "$2" 2>/dev/null
}

# verdict <uid> [dport] [proto] [oif] [gid] [dnat 0|1] [family]: what IHATEADS_API does with a
# packet (dnat=1: a connection the redirect rules sent to the port).
verdict() {
    awk -v uid="$1" -v dport="${2:-15380}" -v proto="${3:-tcp}" -v oif="${4:-lo}" -v gid="${5:-$1}" \
        -v dnat="${6:-0}" -v fam="${7:-v4}" '
    function in_range(v, spec,   p) {
        if (index(spec, "-") > 0) { split(spec, p, "-"); return (v + 0 >= p[1] + 0 && v + 0 <= p[2] + 0) }
        return (v + 0 == spec + 0)
    }
    $1 != fam || $2 != "filter" { next }
    {
        a = 0; for (i = 3; i <= NF; i++) if ($i == "-A") { a = i; break }
        if (a == 0 || $(a + 1) != "IHATEADS_API") next
        ok = 1; tgt = ""; neg = 0
        for (i = a + 2; i <= NF; i++) {
            if ($i == "!") { neg = 1; continue }
            m = -1
            if ($i == "-o") m = ($(i + 1) == oif)
            else if ($i == "-p") m = ($(i + 1) == proto)
            else if ($i == "--dport") m = ($(i + 1) == dport)
            else if ($i == "--gid-owner") m = in_range(gid, $(i + 1))
            else if ($i == "--uid-owner") m = in_range(uid, $(i + 1))
            else if ($i == "--ctstate") m = ($(i + 1) == "DNAT" && dnat == "1")
            else if ($i == "-j") { tgt = $(i + 1) }
            if (m != -1) { if (neg) m = !m; if (!m) ok = 0 }
            neg = 0
        }
        if (ok && tgt != "") { print tgt; found = 1; exit }
    }
    END { if (!found) print "NONE" }' "$RULES"
}
has() { if grep -q -- "$1" "$RULES"; then echo yes; else echo no; fi; }
flag() { sed -n "s/.*$1=\([^ ]*\).*/\1/p" "$STATE"; }
let_in() { case "$(verdict "$@")" in RETURN|NONE) echo in ;; REJECT) echo reset ;; *) echo "?" ;; esac; }
# dport <port> <proto> [uid] [dnat] [family]
port() { let_in "${3:-10200}" "$1" "$2" lo "${3:-10200}" "${4:-0}" "${5:-v4}"; }

# --- daemon running, default port ---
rm -f "$T/run/.ihateads_api_grants" "$T/data/webui_open_access"
cfg '{"enabled":true}'
run 1 'start_api_gate "$W_API"'
check "gate wanted while the daemon runs" "$(flag W_API)" "1"
check "third-party app gets a reset" "$(let_in 10200)" "reset"
check "browser without a grant gets a reset" "$(let_in 10120)" "reset"
check "app in user 10 gets a reset" "$(let_in 1010200)" "reset"
check "root allowed" "$(let_in 0)" "in"
check "system allowed" "$(let_in 1000)" "in"
check "shell allowed" "$(let_in 2000)" "in"
check "system UID of user 10 allowed" "$(let_in 1001000)" "in"
check "daemon GID allowed" "$(let_in 10200 15380 tcp lo 19999)" "in"
check "KernelSU manager allowed" "$(let_in 10050)" "in"
check "MMRL allowed" "$(let_in 10051)" "in"
check "KernelSU manager in user 10 allowed" "$(let_in 1010050)" "in"
check "app: unrelated loopback port untouched" "$(port 8080 tcp)" "in"
check "app: same port off loopback untouched" "$(let_in 10200 15380 tcp wlan0)" "in"
check "reset is a TCP reset" "$(has 'IHATEADS_API -p tcp --dport 15380 -j REJECT --reject-with tcp-reset')" "yes"
check "hooked into filter OUTPUT" "$(has 'v4 filter -t filter -I OUTPUT 1 -j IHATEADS_API')" "yes"
check "v6 hooked into filter OUTPUT" "$(has 'v6 filter -t filter -I OUTPUT 1 -j IHATEADS_API')" "yes"
for fam in v4 v6; do
    for p in 15353 15354 15355 15356; do
        check "$fam app direct TCP to daemon port $p reset" "$(port $p tcp 10200 0 $fam)" "reset"
        check "$fam redirected app connection to $p passes" "$(port $p tcp 10200 1 $fam)" "in"
        check "$fam root to $p passes" "$(port $p tcp 0 0 $fam)" "in"
    done
    for p in 15353 15355; do
        check "$fam app direct DNS (UDP $p) refused" "$(port $p udp 10200 0 $fam)" "reset"
        check "$fam redirected DNS (UDP $p) passes" "$(port $p udp 10200 1 $fam)" "in"
    done
    check "$fam app UDP to the API port untouched (nothing listens)" "$(port 15380 udp 10200 0 $fam)" "in"
    check "$fam manager reaches DNS port" "$(port 15353 udp 10050 0 $fam)" "in"
    check "$fam daemon GID reaches its ports" "$(let_in 0 15354 tcp lo 19999 0 $fam)" "in"
done
check "UDP reject is ICMP (closed-port answer)" "$(has 'IHATEADS_API -p udp --dport 15353 -j REJECT')" "yes"

# --- configured api_port ---
cfg '{"enabled":true,"api_port":18080}'
run 1 'start_api_gate "$W_API"'
check "configured port is gated" "$(let_in 10200 18080)" "reset"
check "old default port then untouched" "$(port 15380 tcp)" "in"

# --- protection paused: the API still runs, so the gate stays ---
cfg '{"enabled":false}'
run 1 'start_api_gate "$W_API"'
check "gate kept with protection paused" "$(let_in 10200)" "reset"

# --- grants ---
cfg '{"enabled":true}'
run 1 'api_grant_add 10120 1800 >/dev/null; compute_desired; start_api_gate "$W_API"'
check "granted browser allowed" "$(let_in 10120)" "in"
check "granted browser in user 10 allowed" "$(let_in 1010120)" "in"
check "other app still reset" "$(let_in 10200)" "reset"
check "grant recorded in the state signature" "$(run 1 'echo "$DESIRED_SIG"' | grep -c 'api=1:15380:.*10120')" "1"
# expired grant
printf '10120 1\n' > "$T/run/.ihateads_api_grants"
run 1 'start_api_gate "$W_API"'
check "expired grant: browser reset again" "$(let_in 10120)" "reset"
run 1 'api_grant_add 10120 1800 >/dev/null'
check "expired lines dropped on the next grant" "$(grep -c '^10120 1$' "$T/run/.ihateads_api_grants")" "0"
check "grant capped at 2 h" "$(run 1 'api_grant_add 10200 999999 >/dev/null; awk -v n="$(now_epoch)" "\$1 ~ /10200\$/ && \$2 - n <= 7200 {c++} END {print c+0}" "$API_GRANTS_FILE"')" "2"
check "grant of a non-uid refused" "$(run 1 'api_grant_add "1; reboot" 60 >/dev/null 2>&1; echo $?')" "1"
check "package lookup" "$(run 1 'package_uid com.android.chrome')" "10120"
check "unknown package has no uid" "$(run 1 'package_uid com.not.installed')" ""
rm -f "$T/run/.ihateads_api_grants"

# --- unreadable packages.list: nobody trusted beyond the platform UIDs ---
mv "$PKGS" "$PKGS.off"
run 1 'start_api_gate "$W_API"'
check "no packages.list: manager not trusted" "$(let_in 10050)" "reset"
check "no packages.list: root still allowed" "$(let_in 0)" "in"
mv "$PKGS.off" "$PKGS"

# --- fail open: an allow rule that did not go in leaves the reject out ---
run 1 'ipt4() { case " $* " in *" --uid-owner 10050 "*) IPT_ADD_ERR=1; return 1 ;; esac; rec v4 "$@"; }; start_api_gate "$W_API"'
check "failed allow rule: no reject" "$(has 'v4 filter -t filter -A IHATEADS_API -p tcp --dport 15380 -j REJECT')" "no"

# --- opt-out flag ---
: > "$T/data/webui_open_access"
run 1 'start_api_gate "$W_API"'
check "opt-out flag: gate off" "$(flag W_API)" "0"
check "opt-out flag: chain removed" "$(has 'filter -t filter -X IHATEADS_API')" "yes"
rm -f "$T/data/webui_open_access"

# --- daemon down: nothing to protect, gate removed ---
run 0 'start_api_gate "$W_API"'
check "daemon down: gate off" "$(flag W_API)" "0"
check "daemon down: no reject" "$(has 'REJECT')" "no"

# --- stop removes it ---
run 1 'stop_rules'
check "stop removes the chain" "$(has 'v4 filter -t filter -X IHATEADS_API')" "yes"
check "stop removes the v6 chain" "$(has 'v6 filter -t filter -X IHATEADS_API')" "yes"

echo
if [ "$FAILED" -eq 0 ]; then echo "all ok"; else echo "$FAILED failed"; fi
exit "$FAILED"
