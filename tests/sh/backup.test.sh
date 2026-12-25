#!/bin/sh
# Off-device checks for module/scripts/backup.sh (uninstall keeps a backup, reinstall restores).
# Everything runs in a temp dir via IHATEADS_DATA_DIR / IHATEADS_BACKUP_DIR; nothing on the host
# is changed. Run: sh tests/sh/backup.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
B="$ROOT/module/scripts/backup.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_bk_test.$$")"
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
D="$T/adb/ihateads"; K="$T/adb"
export IHATEADS_DATA_DIR="$D" IHATEADS_BACKUP_DIR="$K"
mkdir -p "$D/lists" "$D/cacerts" "$D/userscripts" "$D/custom_cacerts"
echo '{"enabled":true,"custom_block":["mine.example"]}' > "$D/config.json"
echo '[Interface]
PrivateKey = SECRET' > "$D/wg0.conf"
echo 'PEM' > "$D/ca.pem"; echo 'KEY' > "$D/ca.key"
echo 'x' > "$D/userscripts/a.user.js"
echo 'CA' > "$D/custom_cacerts/dca42597.0"
touch "$D/disable_ca"
echo 'big list' > "$D/lists/l.txt"; echo 'tok' > "$D/webui_token"

sh "$B" backup >/dev/null 2>&1
check "backup: exit 0" "$?" "0"
A="$(ls -1 "$K"/ihateads-backup-*.tar.gz 2>/dev/null | head -n 1)"
check "backup: archive written" "$([ -f "$A" ] && echo yes)" "yes"
check "backup: archive is 0600" "$(stat -c %a "$A" 2>/dev/null)" "600"
L="$(tar -tzf "$A" | sed 's#^\./##' | sort | tr '\n' ' ')"
for it in ihateads/config.json ihateads/wg0.conf ihateads/ca.pem ihateads/ca.key ihateads/disable_ca ihateads/userscripts/a.user.js ihateads/custom_cacerts/dca42597.0; do
    check "backup: contains $it" "$(echo " $L" | grep -c " $it ")" "1"
done
check "backup: lists not included" "$(echo "$L" | grep -c 'lists')" "0"
check "backup: token not included" "$(echo "$L" | grep -c 'webui_token')" "0"
check "backup: data dir untouched" "$(cat "$D/config.json" | grep -c mine.example)" "1"

# reinstall: data dir gone -> restore everything known
rm -rf "$D"; mkdir -p "$D/lists"
sh "$B" restore >/dev/null 2>&1
check "restore: config back" "$(grep -c mine.example "$D/config.json" 2>/dev/null)" "1"
check "restore: wg key back" "$(grep -c SECRET "$D/wg0.conf" 2>/dev/null)" "1"
check "restore: CA pair back" "$(cat "$D/ca.pem" "$D/ca.key" 2>/dev/null | tr '\n' ' ')" "PEM KEY "
check "restore: userscripts back" "$([ -f "$D/userscripts/a.user.js" ] && echo yes)" "yes"
check "restore: custom CAs back" "$([ -f "$D/custom_cacerts/dca42597.0" ] && echo yes)" "yes"
check "restore: disable_ca back" "$([ -e "$D/disable_ca" ] && echo yes)" "yes"
check "restore: wg conf private" "$(stat -c %a "$D/wg0.conf")" "600"
check "restore: no temp dir left" "$(ls -A "$K" | grep -c restore)" "0"

# live install (config.json exists): restore never overwrites
echo '{"enabled":false}' > "$D/config.json"; echo NEW > "$D/ca.pem"
sh "$B" restore >/dev/null 2>&1
check "restore with config present: untouched" "$(cat "$D/config.json")" '{"enabled":false}'

# a CA generated before restore: neither half restored (no mismatched pair)
rm -f "$D/config.json" "$D/ca.key"; echo NEWPEM > "$D/ca.pem"
sh "$B" restore >/dev/null 2>&1
check "restore: existing ca.pem kept" "$(cat "$D/ca.pem")" "NEWPEM"
check "restore: lone ca.key not restored" "$([ -e "$D/ca.key" ] && echo yes || echo no)" "no"

# old-format archive (config + wg only, from <= v1.0.118) still restores
rm -rf "$K"/ihateads-backup-*.tar.gz "$D"; mkdir -p "$T/old/ihateads" "$D"
echo '{"old":true}' > "$T/old/ihateads/config.json"; echo WG > "$T/old/ihateads/wg1.conf"
(cd "$T/old" && tar -czf "$K/ihateads-backup-20260101-000000.tar.gz" ihateads/config.json ihateads/wg1.conf)
sh "$B" restore >/dev/null 2>&1
check "restore old archive: config" "$(cat "$D/config.json" 2>/dev/null)" '{"old":true}'
check "restore old archive: wg" "$(cat "$D/wg1.conf" 2>/dev/null)" "WG"

# backup failure -> exit 1 (uninstall.sh then keeps the data dir)
printf '#!/bin/sh\nexit 1\n' > "$T/tar"; chmod 0755 "$T/tar"
PATH="$T:$PATH" sh "$B" backup >/dev/null 2>&1
check "backup with failing tar: exit 1" "$?" "1"
rm -f "$T/tar"

# rotation: only the newest stays (the archive holds private keys)
for s in 20260101-000001 20260101-000002; do : > "$K/ihateads-backup-$s.tar.gz"; touch -d "2 days ago" "$K/ihateads-backup-$s.tar.gz"; done
sh "$B" backup >/dev/null 2>&1
check "rotation: 1 backup kept" "$(ls -1 "$K"/ihateads-backup-*.tar.gz | wc -l | tr -d ' ')" "1"
check "rotation: the new one is kept" "$(ls -1t "$K"/ihateads-backup-*.tar.gz | head -n 1 | grep -c 20260101-00000)" "0"

# expiry: a backup older than 30 days is deleted, never restored
rm -f "$K"/ihateads-backup-*.tar.gz
sh "$B" backup >/dev/null 2>&1
touch -d "31 days ago" "$K"/ihateads-backup-*.tar.gz
rm -rf "$D"; mkdir -p "$D"
sh "$B" restore >/dev/null 2>&1
check "expiry: old backup not restored" "$([ -e "$D/config.json" ] && echo restored || echo no)" "no"
check "expiry: old backup deleted" "$(ls -1 "$K"/ihateads-backup-*.tar.gz 2>/dev/null | wc -l | tr -d ' ')" "0"
mkdir -p "$T/fresh/ihateads"; echo '{"f":1}' > "$T/fresh/ihateads/config.json"
(cd "$T/fresh" && tar -czf "$K/ihateads-backup-20261201-000000.tar.gz" ihateads/config.json)
touch -d "29 days ago" "$K/ihateads-backup-20261201-000000.tar.gz"
sh "$B" prune >/dev/null 2>&1
check "expiry: 29 days old backup kept" "$(ls -1 "$K"/ihateads-backup-*.tar.gz 2>/dev/null | wc -l | tr -d ' ')" "1"
sh "$B" restore >/dev/null 2>&1
check "expiry: 29 days old backup restored" "$(cat "$D/config.json" 2>/dev/null)" '{"f":1}'

# uninstall.sh wiring: rm -rf of the data dir only after a verified backup
U="$ROOT/module/uninstall.sh"
check "uninstall.sh: calls backup.sh" "$(grep -c 'scripts/backup.sh" backup && BACKUP_OK=1' "$U")" "1"
check "uninstall.sh: rm -rf guarded" "$(grep -B1 '^    rm -rf "\$DATA_DIR"$' "$U" | grep -c 'BACKUP_OK" -eq 1')" "1"
check "uninstall.sh: no unguarded rm -rf" "$(grep -c '^rm -rf "\$DATA_DIR"' "$U")" "0"

if [ "$FAILED" -ne 0 ]; then
    echo "$FAILED check(s) failed"
    exit 1
fi
echo "all backup shell checks passed"
