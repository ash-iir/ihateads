#!/bin/sh
# Off-device checks for the zero-reboot update in customize.sh (live_swap): the new files are
# staged and verified first; a failed copy leaves the running install exactly as it was (its
# fail-open scripts included); a good one replaces every entry, keeps a running shell's open
# file intact (rename, not rewrite) and leaves no stage behind.
# Run: sh tests/sh/live_swap.test.sh; everything happens in a temp dir.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_swap_test.$$")"
mkdir -p "$T/stub"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
C="$ROOT/module/customize.sh"
for fn in apply_module_perms live_swap live_swap_back; do
    eval "$(sed -n "/^${fn}() {/,/^}/p" "$C")"
done
eval "$(grep '^LIVE_REQUIRED=' "$C")"

mk() { # mk <dir> <version>
    rm -rf "$1"; mkdir -p "$1/bin" "$1/scripts" "$1/webroot"
    for f in service.sh action.sh uninstall.sh scripts/supervise.sh scripts/iptables.sh webroot/app.js; do
        echo "$2 $f" > "$1/$f"
    done
    echo "binary $2" > "$1/bin/ihateadsd"
    printf 'id=ihateads\nversion=%s\n' "$2" > "$1/module.prop"
}

MODPATH="$T/update"; LIVE_MOD="$T/live"; DATA_DIR="$T/data"; mkdir -p "$DATA_DIR"
mk "$LIVE_MOD" old
echo "only old" > "$LIVE_MOD/old_only.sh"
touch "$LIVE_MOD/disable"
mk "$MODPATH" new
echo "x" > "$MODPATH/customize.sh"

# 1. copy fails: cp stubbed to fail -> nothing changes
printf '#!/bin/sh\nexit 1\n' > "$T/stub/cp"; chmod 0755 "$T/stub/cp"
PATH="$T/stub:$PATH" live_swap; rc=$?
check "failed copy: returns 1" "$rc" "1"
check "failed copy: old iptables.sh still there" "$(cat "$LIVE_MOD/scripts/iptables.sh")" "old scripts/iptables.sh"
check "failed copy: old binary still there" "$(cat "$LIVE_MOD/bin/ihateadsd")" "binary old"
check "failed copy: no stage left" "$(ls -A "$LIVE_MOD" | grep -c '^\.iha_')" "0"
rm -f "$T/stub/cp"

# 2. partial copy (a required file arrives empty) -> verify fails, nothing changes
cat > "$T/stub/cp" <<EOF
#!/bin/sh
"$(command -v cp)" "\$@" || exit 1
for d in "\$@"; do :; done
: > "\$d/scripts/iptables.sh" 2>/dev/null
exit 0
EOF
chmod 0755 "$T/stub/cp"
PATH="$T/stub:$PATH" live_swap; rc=$?
check "partial copy: returns 1" "$rc" "1"
check "partial copy: old iptables.sh intact" "$(cat "$LIVE_MOD/scripts/iptables.sh")" "old scripts/iptables.sh"
check "partial copy: no stage left" "$(ls -A "$LIVE_MOD" | grep -c '^\.iha_')" "0"
rm -f "$T/stub/cp"

# 3. good copy; a shell holding the old iptables.sh open keeps reading the old content
exec 7< "$LIVE_MOD/scripts/iptables.sh"
live_swap; rc=$?
check "good copy: returns 0" "$rc" "0"
check "good copy: new iptables.sh" "$(cat "$LIVE_MOD/scripts/iptables.sh")" "new scripts/iptables.sh"
check "good copy: new binary" "$(cat "$LIVE_MOD/bin/ihateadsd")" "binary new"
check "good copy: new module.prop" "$(sed -n 's/^version=//p' "$LIVE_MOD/module.prop")" "new"
check "good copy: open old file unchanged" "$(cat <&7)" "old scripts/iptables.sh"
exec 7<&-
check "good copy: customize.sh not copied" "$([ -e "$LIVE_MOD/customize.sh" ] && echo yes || echo no)" "no"
check "good copy: disable marker removed" "$([ -e "$LIVE_MOD/disable" ] && echo yes || echo no)" "no"
check "good copy: script the new version dropped removed" "$([ -e "$LIVE_MOD/old_only.sh" ] && echo yes || echo no)" "no"
check "good copy: no stage left" "$(ls -A "$LIVE_MOD" | grep -c '^\.iha_\(stage\|old\)$')" "0"
check "good copy: previous version kept for rollback" "$(cat "$LIVE_MOD/.iha_prev/bin/ihateadsd")" "binary old"
check "good copy: rollback marker set" "$([ -f "$DATA_DIR/post_update" ] && echo y)" "y"

# 4. fresh install (no live dir yet)
rm -rf "$LIVE_MOD"
live_swap; rc=$?
check "fresh install: returns 0" "$rc" "0"
check "fresh install: files in place" "$(cat "$LIVE_MOD/scripts/supervise.sh")" "new scripts/supervise.sh"
check "fresh install: no rollback marker" "$([ -f "$DATA_DIR/post_update" ] && echo y || echo n)" "n"

[ "$FAILED" -eq 0 ] && echo "all live swap checks passed"
exit "$FAILED"
