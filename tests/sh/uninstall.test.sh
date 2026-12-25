#!/bin/sh
# Off-device checks for uninstall.sh:
#  - its fallback chain list holds every chain name iptables.sh and wireguard.sh create;
#  - the fallback teardown unhooks, flushes and deletes the chains it finds (also *_O copies,
#    the alternate kill switch and unknown IHATEADS_* chains) and leaves other chains alone;
#  - Certificate Transparency: booted -> flags reading "false" are deleted at once, others kept;
#    not booted (removal at boot) -> a detached job does it once boot completes.
# Tools are stubbed; nothing on the host changes. Run: sh tests/sh/uninstall.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
U="$ROOT/module/uninstall.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_un_test.$$")"
mkdir -p "$T/stub"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
export T

eval "$(grep -A2 '^IHA_CHAINS=' "$U")"
for fn in iha_teardown_chains iha_restore_ct; do
    eval "$(sed -n "/^${fn}() {/,/^}/p" "$U")"
done

# --- every chain name used by the scripts is in the list ------------------------------------
names="$(grep -ho '"IHATEADS_[A-Z0-9_]*"' "$ROOT/module/scripts/iptables.sh" "$ROOT/module/scripts/wireguard.sh" | tr -d '"' | sort -u)"
grep -q 'WG_KS_CHAIN2="${WG_KS_CHAIN}2"' "$ROOT/module/scripts/wireguard.sh" && names="$names IHATEADS_WG_KS2"
missing=""
for n in $names; do
    case " $IHA_CHAINS " in *" $n "*) ;; *) missing="$missing $n" ;; esac
done
check "fallback list covers every chain the scripts create ($(echo $names | wc -w | tr -d ' '))" "${missing:-none}" "none"

# --- fallback teardown ---------------------------------------------------------------------------
cat > "$T/stub/iptables" <<'EOS'
#!/bin/sh
echo "$*" >> "$T/log4"
case " $* " in
    *" -L "*) exit 0 ;;
    *" -t filter -S"*) cat "$T/filter4"; exit 0 ;;
    *" -t "*" -S"*) exit 0 ;;
    *" -D "*)
        j="$(echo "$*" | sed 's/.*-D //')"
        grep -qx "$j" "$T/jumps" 2>/dev/null || exit 1
        grep -vx "$j" "$T/jumps" > "$T/jumps.n"; mv "$T/jumps.n" "$T/jumps"; exit 0 ;;
esac
exit 0
EOS
printf '#!/bin/sh\nexit 1\n' > "$T/stub/ip6tables"
chmod 0755 "$T/stub/iptables" "$T/stub/ip6tables"
cat > "$T/filter4" <<'EOF'
-P OUTPUT ACCEPT
-N fw_OUTPUT
-N IHATEADS_API_O
-N IHATEADS_WG_KS2
-N IHATEADS_FUTURE
-A OUTPUT -j fw_OUTPUT
-A OUTPUT -j IHATEADS_API_O
-A OUTPUT -j IHATEADS_WG_KS2
-A IHATEADS_WG_KS2 -j IHATEADS_FUTURE
EOF
printf 'OUTPUT -j IHATEADS_API_O\nOUTPUT -j IHATEADS_WG_KS2\n' > "$T/jumps"
PATH="$T/stub:$PATH" iha_teardown_chains
L="$(cat "$T/log4")"
for c in IHATEADS_API_O IHATEADS_WG_KS2; do
    check "jump to $c removed" "$(echo "$L" | grep -c -- "-t filter -D OUTPUT -j $c\$")" "2"
done
for c in IHATEADS_API_O IHATEADS_WG_KS2 IHATEADS_FUTURE; do
    check "$c flushed + deleted" "$(echo "$L" | grep -c -- "-t filter -[FX] $c\$")" "2"
done
check "other chains untouched" "$(echo "$L" | grep -c 'fw_OUTPUT')" "0"
check "absent chains not touched" "$(echo "$L" | grep -c -- '-X IHATEADS_DNS$')" "0"
check "all hook jumps gone" "$(cat "$T/jumps")" ""

# --- Certificate Transparency --------------------------------------------------------------------
cat > "$T/stub/getprop" <<'EOS'
#!/bin/sh
cat "$T/boot" 2>/dev/null
EOS
cat > "$T/stub/device_config" <<'EOS'
#!/bin/sh
case "$1" in
    get) cat "$T/ct_$3" 2>/dev/null ;;
    delete) echo "delete $3" >> "$T/ctlog" ;;
esac
EOS
printf '#!/bin/sh\nexec /bin/sleep 0.1\n' > "$T/stub/sleep"
chmod 0755 "$T/stub/getprop" "$T/stub/device_config" "$T/stub/sleep"
F1=com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled
F2=CertificateTransparencyLogList__service_enabled

echo 1 > "$T/boot"; echo false > "$T/ct_$F1"; echo true > "$T/ct_$F2"; : > "$T/ctlog"
PATH="$T/stub:$PATH" iha_restore_ct
check "booted: only the flag reading false is deleted" "$(cat "$T/ctlog")" "delete $F1"

echo 0 > "$T/boot"; echo false > "$T/ct_$F2"; : > "$T/ctlog"
PATH="$T/stub:$PATH" iha_restore_ct
sleep 1
check "not booted: nothing deleted yet" "$(cat "$T/ctlog")" ""
echo 1 > "$T/boot"
i=0
while [ "$i" -lt 30 ] && [ "$(wc -l < "$T/ctlog")" -lt 2 ]; do sleep 0.2; i=$((i + 1)); done
check "after boot completed: both false flags deleted" "$(sort "$T/ctlog" | tr '\n' ';')" "delete $F2;delete $F1;"

[ "$FAILED" -eq 0 ] && echo "all uninstall checks passed"
exit "$FAILED"
