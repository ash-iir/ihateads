#!/bin/sh
# Off-device checks for tools/release_checks.sh in a throwaway git repo.
# Run: sh tests/sh/release_checks.test.sh
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RC="$ROOT/tools/release_checks.sh"
T="$(mktemp -d 2>/dev/null || echo "/tmp/iha_rel_test.$$")"
trap 'rm -rf "$T"' EXIT
FAILED=0
check() {
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 -> got '$2', want '$3'"; FAILED=$((FAILED + 1)); fi
}
command -v git >/dev/null 2>&1 || { echo "skip: no git"; exit 0; }
R="$T/repo"
mkdir -p "$R/module"
g() { git -C "$R" -c user.name=t -c user.email=t@t -c commit.gpgsign=false -c tag.gpgsign=false "$@" >/dev/null 2>&1; }
setv() { # setv <version> <code> [<top version> <top code>]
    printf 'id=ihateads\nversion=%s\nversionCode=%s\n' "$1" "$2" > "$R/module/module.prop"
    printf 'id=ihateads\nversion=%s\nversionCode=%s\n' "${3:-$1}" "${4:-$2}" > "$R/module.prop"
    printf '{\n  "version": "%s",\n  "versionCode": %s,\n  "zipUrl": "https://github.com/ash-iir/ihateads/releases/download/%s/ihateads-%s-universal.zip"\n}\n' "$1" "$2" "$1" "$1" > "$R/update.json"
}
run() { IHATEADS_REPO_ROOT="$R" sh "$RC" "$1" >/dev/null 2>&1; echo $?; }
g init -q
setv v1.0.9 9; g add -A; g commit -qm a; g tag v1.0.9
setv v1.0.10 10; g add -A; g commit -qm b; g tag v1.0.10

setv v1.0.11 11
check "stable, consistent, code up" "$(run v1.0.11)" "0"
check "canary of the next version" "$(run v1.0.11-canary.1)" "0"
check "canary tag before the version bump" "$(run v1.0.12-canary.1)" "1"
check "re-run of an existing stable tag (v1.0.10 vs v1.0.9)" "$(setv v1.0.10 10; run v1.0.10)" "0"
setv v1.0.11 11
check "bad tag" "$(run 1.0.11)" "1"
check "tag differs from module.prop" "$(run v1.0.12)" "1"
setv v1.0.11 11 v1.0.11 10
check "root module.prop versionCode differs" "$(run v1.0.11)" "1"
setv v1.0.11 11 v1.0.10 11
check "root module.prop version differs" "$(run v1.0.11)" "1"
setv v1.0.11 10
check "versionCode not increased" "$(run v1.0.11)" "1"
setv v1.0.11 11
printf '{\n  "version": "v1.0.10",\n  "versionCode": 10,\n  "zipUrl": "https://github.com/ash-iir/ihateads/releases/download/v1.0.10/ihateads-v1.0.10-universal.zip"\n}\n' > "$R/update.json"
check "stale update.json only warns" "$(run v1.0.11)" "0"
check "stale update.json warning printed" "$(IHATEADS_REPO_ROOT="$R" sh "$RC" v1.0.11 2>&1 | grep -c 'update.json')" "1"
printf '{\n  "version": "v1.0.10",\n  "versionCode": 10,\n  "zipUrl": "https://github.com/ash-iir/ihateads/releases/download/v1.0.9/ihateads-v1.0.10-universal.zip"\n}\n' > "$R/update.json"
check "wrong update.json zipUrl fails" "$(run v1.0.11)" "1"

[ "$FAILED" -eq 0 ] && echo "all release check tests passed"
exit "$FAILED"
