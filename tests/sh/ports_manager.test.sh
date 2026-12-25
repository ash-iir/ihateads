#!/bin/sh
# Off-device checks for action.sh / service.sh helpers:
#  - api_port / dns ports come from the top level of config.json only, and only when 1-65535;
#  - is_magisk trusts the manager's environment (KSU / APATCH / MAGISK_VER) over leftover folders.
# Run: sh tests/sh/ports_manager.test.sh; nothing on the host changes.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_pm_test.$$")"
mkdir -p "$T/data" "$T/mod/scripts" "$T/stub"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
cp "$ROOT/module/scripts/iptables.sh" "$T/mod/scripts/iptables.sh"
printf '#!/bin/sh\nexit 1\n' > "$T/stub/iptables"; chmod 0755 "$T/stub/iptables"
export PATH="$T/stub:$PATH"
A="$ROOT/module/action.sh"
S="$ROOT/module/service.sh"
eval "$(sed -n '/^api_port() {/,/^}/p' "$A")"
eval "$(sed -n '/^is_magisk() {/,/^}/p' "$A")"
eval "$(sed -n '/^cfg_port() {/,/^}/p' "$S")"
MODDIR="$T/mod"; DATA_DIR="$T/data"

port_for() { printf '%s' "$1" > "$T/data/config.json"; api_port; }
check "api_port: top level" "$(port_for '{"api_port":15390}')" "15390"
check "api_port: nested key ignored (minified, nested last)" "$(port_for '{"api_port":15391,"proxy":{"api_port":9}}')" "15391"
check "api_port: only nested -> default" "$(port_for '{"p":{"api_port":9}}')" "15380"
check "api_port: out of range -> default" "$(port_for '{"api_port":70000}')" "15380"
check "api_port: zero -> default" "$(port_for '{"api_port":0}')" "15380"
check "api_port: leading zeros" "$(port_for '{"api_port":0080}')" "80"
rm -f "$T/data/config.json"
check "api_port: no config -> default" "$(api_port)" "15380"

CFG_PORTS="dns_port=5353
dns6_port=99999"
check "cfg_port: valid" "$(cfg_port dns_port 15353)" "5353"
check "cfg_port: out of range -> default" "$(cfg_port dns6_port 15355)" "15355"
check "cfg_port: missing -> default" "$(cfg_port http_port 15354)" "15354"

# is_magisk: env first; folders only when no env is set (the /data/adb ones exist only on a phone)
mg() { env -i PATH="$T/stub:/usr/bin:/bin" KSU="$1" APATCH="$2" MAGISK_VER="$3" sh -c "$(sed -n '/^is_magisk() {/,/^}/p' "$A"); is_magisk && echo magisk || echo other"; }
check "KSU=true -> not Magisk" "$(mg true '' '')" "other"
check "APATCH=true -> not Magisk" "$(mg '' true '')" "other"
check "MAGISK_VER set -> Magisk (leftover ksu folders do not matter)" "$(mg '' '' 27.0)" "magisk"
printf '#!/bin/sh\necho 27.0:MAGISK\n' > "$T/stub/magisk"; chmod 0755 "$T/stub/magisk"
check "no env, working magisk binary -> Magisk" "$(mg '' '' '')" "magisk"

[ "$FAILED" -eq 0 ] && echo "all port / manager checks passed"
exit "$FAILED"
