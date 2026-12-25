#!/bin/sh
# Off-device checks for iptables.sh load_config / the sync signature:
#  - the one-pass top-level read gives exactly what json_get_top_scalar gives per key
#    (nested keys of the same name, minified and pretty JSON, missing and odd values);
#  - the signature no longer changes with the config file's mtime alone, but does change with
#    every config value the rules are built from.
# Tools are stubbed; nothing on the host changes. Run: sh tests/sh/config_sig.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IPT="$ROOT/module/scripts/iptables.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_sig_test.$$")"
mkdir -p "$T/stub" "$T/data" "$T/run"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
for tool in iptables ip6tables ip pidof getprop cmd settings dumpsys; do
    printf '#!/bin/sh\nexit 1\n' > "$T/stub/$tool"
    chmod 0755 "$T/stub/$tool"
done
export PATH="$T/stub:$PATH"
lib() {
    IHATEADS_IPT_LIB=1 IHATEADS_DATA_DIR="$T/data" IHATEADS_RUN_DIR="$T/run" \
        IHATEADS_PACKAGES_LIST="$T/none" sh -c ". \"\$1\"; $1" _ "$IPT" 2>/dev/null
}
KEYS="enabled dns_port dns6_port http_port https_mitm_enabled system_ca_trust block_doh_bypass sni_block sni_block_port api_port"
per_key() {
    lib "for k in $KEYS; do v=\"\$(json_get_top_scalar \$k)\"; [ -n \"\$v\" ] && echo \"\$k=\$v\"; done"
}
one_pass() {
    lib "json_get_top_scalars $KEYS | grep -v '=\$'"
}
n=0
for cfg in \
    '{"enabled":true,"dns_port":5353,"proxy":{"dns_port":1,"api_port":2},"api_port":15390}' \
    '{
  "profiles": [{"enabled": false, "http_port": 9}],
  "enabled": false,
  "http_port": 18443,
  "sni_block": true, "sni_block_port": 0,
  "userscripts": [{"code": "var x = {\"api_port\": 7};"}],
  "system_ca_trust": false
}' \
    '{"note":"dns_port","dns6_port":"x","block_doh_bypass":true,"https_mitm_enabled":true}' \
    '{}' ; do
    n=$((n + 1))
    printf '%s' "$cfg" > "$T/data/config.json"
    check "one pass == per key (config $n)" "$(one_pass | sort | tr '\n' ' ')" "$(per_key | sort | tr '\n' ' ')"
done

printf '%s' '{"enabled":true,"dns_port":5353,"proxy":{"dns_port":1,"api_port":2},"api_port":15390}' > "$T/data/config.json"
check "one pass: nested keys ignored" "$(one_pass | sort | tr '\n' ' ')" "api_port=15390 dns_port=5353 enabled=true "

sig() {
    lib 'load_config; compute_desired; echo "$DESIRED_SIG"'
}
printf '%s' '{"enabled":true,"dns_port":15353,"excluded_uids":[10100],"firewall_rules":[],"lists":[1]}' > "$T/data/config.json"
touch -d '2 minutes ago' "$T/data/config.json"
S0="$(sig)"
check "signature computed" "$(echo "$S0" | grep -c ' cfgv=[0-9]')" "1"
check "signature has no config mtime" "$(echo "$S0" | grep -c ' cfg=')" "0"
touch "$T/data/config.json"
check "same values, new mtime: same signature" "$(sig)" "$S0"
printf '%s' '{"enabled":true,"dns_port":15353,"excluded_uids":[10100],"firewall_rules":[],"lists":[1,2,3]}' > "$T/data/config.json"
check "unrelated value changed: same signature" "$(sig)" "$S0"
printf '%s' '{"enabled":true,"dns_port":15354,"excluded_uids":[10100],"firewall_rules":[],"lists":[1]}' > "$T/data/config.json"
check "dns_port changed: new signature" "$([ "$(sig)" != "$S0" ] && echo changed)" "changed"
printf '%s' '{"enabled":true,"dns_port":15353,"excluded_uids":[10100,10200],"firewall_rules":[],"lists":[1]}' > "$T/data/config.json"
check "excluded_uids changed: new signature" "$([ "$(sig)" != "$S0" ] && echo changed)" "changed"
printf '%s' '{"enabled":true,"dns_port":15353,"excluded_uids":[10100],"gaming_uids":[10300],"firewall_rules":[],"lists":[1]}' > "$T/data/config.json"
check "gaming_uids changed: new signature" "$([ "$(sig)" != "$S0" ] && echo changed)" "changed"
printf '%s' '{"enabled":true,"dns_port":15353,"excluded_uids":[10100],"dns_direct_uids":[10400],"firewall_rules":[],"lists":[1]}' > "$T/data/config.json"
check "dns_direct_uids changed: new signature" "$([ "$(sig)" != "$S0" ] && echo changed)" "changed"

[ "$FAILED" -eq 0 ] && echo "all config/signature checks passed"
exit "$FAILED"
