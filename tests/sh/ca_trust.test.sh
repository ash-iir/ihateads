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
# The CA must really be in the zygote's trust store (fake roots here) before 443 is redirected.
Z="$T/zygote_root"
mkdir -p "$Z/apex/com.android.conscrypt/cacerts"
export IHATEADS_CA_REF_ROOTS="$Z"
printf 'IHA-CA\n' > "$D/cacerts/5047564e.0"
printf '{"enabled":true,"https_mitm_enabled":true,"https_uids":[10123]}' > "$D/config.json"
check "iptables.sh: CA not in trust store -> mitm false" "$(ipt_state)" "false/true"
printf 'OLD-CA\n' > "$Z/apex/com.android.conscrypt/cacerts/5047564e.0"
check "iptables.sh: stale CA (other content) in trust store -> mitm false" "$(ipt_state)" "false/true"
cp "$D/cacerts/5047564e.0" "$Z/apex/com.android.conscrypt/cacerts/5047564e.0"
check "iptables.sh: trust default + CA in APEX store -> mitm true" "$(ipt_state)" "true/true"
rm -rf "$Z/apex"
mkdir -p "$Z/system/etc/security/cacerts"
check "iptables.sh: no APEX, CA missing in /system store -> mitm false" "$(ipt_state)" "false/true"
cp "$D/cacerts/5047564e.0" "$Z/system/etc/security/cacerts/"
check "iptables.sh: no APEX, CA in /system store -> mitm true" "$(ipt_state)" "true/true"
# Android 11-13 with an updated Conscrypt module: APEX folder exists but is never read.
mkdir -p "$Z/apex/com.android.conscrypt/cacerts"
cp "$D/cacerts/5047564e.0" "$Z/apex/com.android.conscrypt/cacerts/"
rm -f "$Z/system/etc/security/cacerts/5047564e.0"
check "iptables.sh: SDK 33, CA only in APEX store -> mitm false" "$(IHATEADS_SDK=33 ipt_state)" "false/true"
check "iptables.sh: SDK 34, CA in APEX store -> mitm true" "$(IHATEADS_SDK=34 ipt_state)" "true/true"
cp "$D/cacerts/5047564e.0" "$Z/system/etc/security/cacerts/"
check "iptables.sh: SDK 33, CA in /system store -> mitm true" "$(IHATEADS_SDK=33 ipt_state)" "true/true"
rm -rf "$Z/apex"
rm -f "$D/cacerts/5047564e.0"
check "iptables.sh: no exported CA at all -> mitm false" "$(ipt_state)" "false/true"
cp "$Z/system/etc/security/cacerts/5047564e.0" "$D/cacerts/"
printf '{"enabled":true,"https_mitm_enabled":true,"system_ca_trust":false,"https_uids":[10123]}' > "$D/config.json"
check "iptables.sh: trust off -> mitm false" "$(ipt_state)" "false/false"
printf '{"enabled":true,"https_mitm_enabled":true,"https_uids":[10123]}' > "$D/config.json"
touch "$D/disable_ca"
check "iptables.sh: disable_ca file -> mitm false" "$(ipt_state)" "false/false"
rm -f "$D/disable_ca"

rm -f "$D/cacerts/5047564e.0"
unset IHATEADS_CA_REF_ROOTS

# --- CT overlay ownership (cacert.sh ct_owner): only IHateAds's own mount on top counts ---
CTFN="$(sed -n "/^CT_FN=\"\$(cat <<'CTFN_EOF'\$/,/^CTFN_EOF\$/p" "$CACERT" | sed '1d;$d' | sed "s#/proc/self/mountinfo#$T/mi#")"
ct_case() {
    printf '%s\n' "$1" > "$T/mi"
    sh -c "$CTFN
ct_owner" 2>/dev/null
}
check "ct_owner: nothing mounted" "$(ct_case '30 20 0:5 / /data rw - f2fs /dev/block/dm-50 rw')" "none"
check "ct_owner: named IHateAds tmpfs" "$(ct_case '40 30 0:6 / /data/misc/keychain/ct ro,relatime shared:9 - tmpfs ihateads_ct ro,seclabel,mode=555')" "ours"
check "ct_owner: <= v1.0.118 unnamed ro 555 tmpfs" "$(ct_case '40 30 0:6 / /data/misc/keychain/ct ro,relatime - tmpfs tmpfs ro,seclabel,mode=555')" "legacy"
check "ct_owner: another module's rw tmpfs" "$(ct_case '40 30 0:6 / /data/misc/keychain/ct rw,relatime - tmpfs tmpfs rw,seclabel,mode=755')" "foreign"
check "ct_owner: another module's bind mount" "$(ct_case '40 30 253:5 /adb/modules/x/ct /data/misc/keychain/ct rw - f2fs /dev/block/dm-50 rw')" "foreign"
check "ct_owner: foreign mounted on top of ours" "$(ct_case '40 30 0:6 / /data/misc/keychain/ct ro - tmpfs ihateads_ct ro,mode=555
41 40 0:7 / /data/misc/keychain/ct rw - tmpfs tmpfs rw,mode=755')" "foreign"
check "ct_owner: ours on top of a foreign one" "$(ct_case '41 30 0:7 / /data/misc/keychain/ct rw - tmpfs tmpfs rw,mode=755
50 41 0:8 / /data/misc/keychain/ct ro - tmpfs ihateads_ct ro,mode=555')" "ours"
for f in "$ROOT/module/scripts/supervise.sh" "$ROOT/module/uninstall.sh"; do
    check "${f##*/}: CT cleanup uses the ownership check" "$(grep -c 'ct_unmount_ours' "$f")" "2"
    check "${f##*/}: no blanket CT unmount left" "$(grep -c 'keychain/ct .\* - tmpfs " /proc/self/mountinfo' "$f")" "0"
done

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


# --- v1.0.127: custom CAs + user-store CAs (trust_user_certs) ---
X="$T/misc"; CU="$D/custom_cacerts"
mkdir -p "$X/0/cacerts-added" "$X/10/cacerts-added" "$CU"
export IHATEADS_USER_MISC="$X"
rm -f "$D"/cacerts/*
printf 'IHA\n' > "$D/cacerts/5047564e.0"
printf 'IHA\n' > "$X/0/cacerts-added/5047564e.0"            # IHateAds's own CA synced for Chrome
printf 'USER-A\n' > "$X/0/cacerts-added/aaaaaaaa.0"
printf 'USER-B\n' > "$X/10/cacerts-added/bbbbbbbb.0"
printf 'junk\n' > "$X/10/cacerts-added/readme.txt"
printf 'CUSTOM-C\n' > "$CU/cccccccc.0"
printf 'CUSTOM-A\n' > "$CU/aaaaaaaa.0"                      # same hash as a user cert, other content
printf 'x\n' > "$CU/.cccccccc.0.tmp"
lib() { IHATEADS_CACERT_LIB=1 sh -c '. "$1"; shift; "$@"' sh "$CACERT" "$@" 2>/dev/null; }
names() { for p in $(lib extra_sources); do printf '%s ' "${p#$T/}"; done; }
printf '{"system_ca_trust":true}' > "$D/config.json"
check "extras: user trust off -> custom CAs only" "$(names)" "data/custom_cacerts/aaaaaaaa.0 data/custom_cacerts/cccccccc.0 "
printf '{"system_ca_trust":true,"trust_user_certs":true}' > "$D/config.json"
check "extras: user trust on -> + every user's store, not the IHateAds CA" "$(names)" "data/custom_cacerts/aaaaaaaa.0 data/custom_cacerts/cccccccc.0 misc/0/cacerts-added/aaaaaaaa.0 misc/10/cacerts-added/bbbbbbbb.0 "
printf '{"trust_user_certs": false, "proxy":{"trust_user_certs":true}}' > "$D/config.json"
check "extras: nested key ignored" "$(lib user_trust_enabled && echo on || echo off)" "off"
check "store names" "$(for n in aaaaaaaa.0 aaaaaaaa.12 AAAAAAAA.0 aaaaaaa.0 aaaaaaaa. aaaaaaaa.0.bak; do lib is_store_name "$n" && printf '1' || printf '0'; done)" "110000"

# plan: a different cert with the same hash moves to .1, an identical one is not added twice
ST="$T/stage"; mkdir -p "$ST"
printf 'SYSTEM-ROOT\n' > "$ST/aaaaaaaa.0"
printf 'CUSTOM-C\n' > "$ST/cccccccc.0"
printf '{"trust_user_certs":true}' > "$D/config.json"
check "plan: names IHateAds adds" "$(lib plan_extras "$ST" | tr -s ' ' | sed 's/^ //')" "aaaaaaaa.1 aaaaaaaa.2 bbbbbbbb.0"
check "plan: system root untouched" "$(cat "$ST/aaaaaaaa.0")" "SYSTEM-ROOT"
check "plan: custom A at .1" "$(cat "$ST/aaaaaaaa.1")" "CUSTOM-A"
check "plan: user A at .2" "$(cat "$ST/aaaaaaaa.2")" "USER-A"
check "plan: identical cert not duplicated" "$(ls "$ST" | grep -c '^cccccccc')" "1"

# full run, system CA trust off but custom / user CAs wanted: they are planned + recorded,
# the IHateAds CA is not, and the user stores stay exactly as they were
printf '{"system_ca_trust":false,"trust_user_certs":true}' > "$D/config.json"
printf 'old\n' > "$D/cacerts_injected.list"
printf 'dddddddd.0\n' >> "$D/cacerts_injected.list"
before="$(ls -R "$X" | tr '\n' ' ')"
sh "$CACERT" >/dev/null 2>&1
check "extras run: exit 0" "$?" "0"
check "extras run: injected list" "$(tr '\n' ' ' < "$D/cacerts_injected.list")" "aaaaaaaa.0 cccccccc.0 aaaaaaaa.1 bbbbbbbb.0 "
# (dddddddd.0 was dropped; the synchronous full pass took it out everywhere, so it is forgotten)
check "extras run: dropped names forgotten after a full pass" "$([ -e "$D/cacerts_dropped.list" ] && echo present || echo gone)" "gone"
check "extras run: user stores untouched" "$(ls -R "$X" | tr '\n' ' ')" "$before"
check "extras run: no stage dir / lock left" "$(ls -A "$R" | tr -d '\n')" ""
check "--status: trust_user_certs" "$(sh "$CACERT" --status 2>/dev/null | sed -n 's/^trust_user_certs=//p')" "on"
check "--status: injected" "$(sh "$CACERT" --status 2>/dev/null | sed -n 's/^injected= *//p')" "aaaaaaaa.0 cccccccc.0 aaaaaaaa.1 bbbbbbbb.0"

# nothing wanted any more: everything IHateAds recorded is forgotten, user stores untouched
rm -f "$CU"/*.0
printf '{"system_ca_trust":false,"trust_user_certs":false}' > "$D/config.json"
sh "$CACERT" >/dev/null 2>&1
check "all off: exit 0" "$?" "0"
check "all off: injected list removed" "$([ -e "$D/cacerts_injected.list" ] && echo present || echo gone)" "gone"
check "all off: dropped list removed" "$([ -e "$D/cacerts_dropped.list" ] && echo present || echo gone)" "gone"
check "all off: user certs kept" "$(ls "$X/0/cacerts-added" "$X/10/cacerts-added" | grep -c '\.0$')" "3"

# --- v1.0.128: fast Apply ---
# one PID per distinct mount namespace, from one stat call
L="$(IHATEADS_CACERT_LIB=1 sh -c '. "$1"; unique_ns_pids' sh "$CACERT")"
check "unique_ns_pids: lines are '<inode> <pid>'" "$(echo "$L" | grep -cvE '^[0-9]+ [0-9]+$')" "0"
check "unique_ns_pids: each namespace once" "$(echo "$L" | awk '{print $1}' | sort | uniq -d | wc -l | tr -d ' ')" "0"
own="$(stat -L -c %i /proc/self/ns/mnt 2>/dev/null)"
if [ -n "$own" ]; then
    check "unique_ns_pids: own namespace listed" "$(echo "$L" | awk -v i="$own" '$1 == i' | wc -l | tr -d ' ')" "1"
fi
# a lock left by a killed run (owner pid gone) is broken at once, not after 3 minutes
mkdir -p "$R/.ihateads_ca.lock"
sh -c 'sleep 0' & dead=$!; wait "$dead" 2>/dev/null
echo "$dead" > "$R/.ihateads_ca.lock.pid"
res="$(IHATEADS_CACERT_LIB=1 sh -c '. "$1"; acquire_lock 2 && echo got && cat "$LOCK_DIR.pid" && release_lock' sh "$CACERT")"
check "dead lock owner: lock taken at once" "$(echo "$res" | head -n 1)" "got"
check "dead lock owner: new owner recorded" "$([ "$(echo "$res" | sed -n 2p)" != "$dead" ] && echo new || echo old)" "new"
check "dead lock owner: released" "$(ls -A "$R" | tr -d '\n')" ""
# a live owner keeps its lock (the waiter gives up after its tries)
mkdir -p "$R/.ihateads_ca.lock"; echo "$$" > "$R/.ihateads_ca.lock.pid"
res="$(IHATEADS_CACERT_LIB=1 sh -c '. "$1"; acquire_lock 2 && echo got || echo busy' sh "$CACERT")"
check "live lock owner: lock kept" "$res" "busy"
rm -f "$R/.ihateads_ca.lock.pid"; rmdir "$R/.ihateads_ca.lock"
# the daemon's Apply (IHATEADS_CA_SYNC=1) never reports success for a run that skipped
printf '{"system_ca_trust":true}' > "$D/config.json"
printf 'x' > "$D/cacerts/abcdef12.0"
mkdir -p "$R/.ihateads_ca.lock"; echo "$$" > "$R/.ihateads_ca.lock.pid"; touch "$R/.ihateads_ca.lock"
IHATEADS_CA_SYNC=1 IHATEADS_CA_LOCK_TRIES=2 sh "$CACERT" >/dev/null 2>&1
check "sync run with the lock busy: exit 75" "$?" "75"
rm -f "$R/.ihateads_ca.lock.pid"; rmdir "$R/.ihateads_ca.lock"; rm -f "$D/cacerts/abcdef12.0"
rm -rf "$R"/.ihateads_cacerts_stage* "$R/.ihateads_ca_progress"

if [ "$FAILED" -ne 0 ]; then
    echo "$FAILED check(s) failed"
    exit 1
fi
echo "all CA trust shell checks passed"
