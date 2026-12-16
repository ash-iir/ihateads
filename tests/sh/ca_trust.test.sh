#!/bin/sh
# Off-device checks for the system CA trust switch (issue #17): how cacert.sh / iptables.sh
# read "system_ca_trust" from config.json (+ the disable_ca file), and that cacert.sh with
# trust off never injects anything and removes only IHateAds's own user-store certs.
# Everything runs in a temp dir (IHATEADS_DATA_DIR / IHATEADS_RUN_DIR / IHATEADS_USER_CACERTS);
# nothing on the host is changed. Run: sh tests/sh/ca_trust.test.sh  (also with bash / busybox sh)
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CACERT="$ROOT/module/scripts/cacert.sh"
IPT="$ROOT/module/scripts/iptables.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_ca_test.$$")"
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}

D="$T/data"; R="$T/run"; U="$T/user_cacerts"; S="$T/stub"
mkdir -p "$D/cacerts" "$R" "$U" "$S"
# Stubs so the scripts never reach real tools that change state (they would fail as non-root
# anyway): iptables / device_config / am / getprop / nsenter all answer "no".
for tool in iptables ip6tables device_config am getprop nsenter cmd; do
    printf '#!/bin/sh\nexit 1\n' > "$S/$tool"
    chmod 0755 "$S/$tool"
done
export PATH="$S:$PATH"
export IHATEADS_DATA_DIR="$D" IHATEADS_RUN_DIR="$R" IHATEADS_USER_CACERTS="$U"

status() { sh "$CACERT" --status 2>/dev/null | sed -n 's/^system_ca_trust=//p'; }

# --- flag reading (cacert.sh --status) ---
rm -f "$D/config.json"
check "no config.json -> on (existing behaviour)" "$(status)" "on"
printf '{\n  "enabled": true,\n  "https_mitm_enabled": true,\n  "system_ca_trust": true\n}\n' > "$D/config.json"
check "pretty JSON true -> on" "$(status)" "on"
printf '{\n  "enabled": true,\n  "system_ca_trust": false,\n  "dns_port": 15353\n}\n' > "$D/config.json"
check "pretty JSON false -> off" "$(status)" "off"
printf '{"enabled":true,"system_ca_trust":false,"dns_port":15353}' > "$D/config.json"
check "minified JSON false -> off" "$(status)" "off"
printf '{"enabled":true,"dns_port":15353}' > "$D/config.json"
check "key missing -> on" "$(status)" "on"
printf '{"userscripts":[{"id":"x","code":"var o={\\"system_ca_trust\\": false};"}],"proxy":{"system_ca_trust":false},"system_ca_trust":true}' > "$D/config.json"
check "nested / string occurrences ignored -> on" "$(status)" "on"
printf '{"enabled":true}' > "$D/config.json"
touch "$D/disable_ca"
check "disable_ca file -> off" "$(status)" "off"
rm -f "$D/disable_ca"

# --- iptables.sh: HTTPS MITM redirect forced off without CA trust ---
sed -n '1,/^case "\${1:-status}" in/p' "$IPT" | sed '$d' > "$T/ipt_funcs.sh"
ipt_state() {
    sh -c '. "$1"; load_config; echo "$HTTPS_MITM_ENABLED/$CA_TRUST"' sh "$T/ipt_funcs.sh" 2>/dev/null
}
printf '{"enabled":true,"https_mitm_enabled":true,"https_uids":[10123]}' > "$D/config.json"
check "iptables.sh: trust default -> mitm true" "$(ipt_state)" "true/true"
printf '{"enabled":true,"https_mitm_enabled":true,"system_ca_trust":false,"https_uids":[10123]}' > "$D/config.json"
check "iptables.sh: trust off -> mitm false" "$(ipt_state)" "false/false"
printf '{"enabled":true,"https_mitm_enabled":true,"https_uids":[10123]}' > "$D/config.json"
touch "$D/disable_ca"
check "iptables.sh: disable_ca file -> mitm false" "$(ipt_state)" "false/false"
rm -f "$D/disable_ca"

# --- cacert.sh with trust off: no injection, only IHateAds's own user-store certs removed ---
printf 'IHA\n' > "$D/cacerts/abcdef12.0"
printf 'IHA\n' > "$U/abcdef12.0"
printf 'IHA-default\n' > "$U/5047564e.0"
printf 'OTHER\n' > "$U/11111111.0"
printf '{"enabled":true,"system_ca_trust":false}' > "$D/config.json"
sh "$CACERT" >/dev/null 2>&1
check "trust off: exit 0" "$?" "0"
check "trust off: exported IHateAds cert removed from user store" "$([ -e "$U/abcdef12.0" ] && echo present || echo gone)" "gone"
check "trust off: default IHateAds cert removed from user store" "$([ -e "$U/5047564e.0" ] && echo present || echo gone)" "gone"
check "trust off: other CA kept" "$([ -e "$U/11111111.0" ] && echo present || echo gone)" "present"
check "trust off: no stage dir / lock left" "$(ls -A "$R" | tr -d '\n')" ""

# explicit --remove works the same and is idempotent
printf 'IHA\n' > "$U/abcdef12.0"
sh "$CACERT" --remove >/dev/null 2>&1
check "--remove: exit 0" "$?" "0"
check "--remove: IHateAds cert removed" "$([ -e "$U/abcdef12.0" ] && echo present || echo gone)" "gone"
check "--remove: other CA kept" "$([ -e "$U/11111111.0" ] && echo present || echo gone)" "present"
sh "$CACERT" --remove >/dev/null 2>&1
check "--remove twice: exit 0" "$?" "0"

# a phase 2 started before trust was turned off stops without injecting
mkdir -p "$R/.ihateads_cacerts_stage.4242" "$R/.ihateads_ca.lock"
sh "$CACERT" --phase2 "$R/.ihateads_cacerts_stage.4242" 1 "" >/dev/null 2>&1
check "phase2 with trust off: stage + lock cleaned" "$(ls -A "$R" | tr -d '\n')" ""

if [ "$FAILED" -ne 0 ]; then
    echo "$FAILED check(s) failed"
    exit 1
fi
echo "all CA trust shell checks passed"
