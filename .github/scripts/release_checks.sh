#!/bin/sh
# Release consistency checks (CI, before anything is built).
# Usage: sh .github/scripts/release_checks.sh <tag>      e.g. v1.0.151 or v1.0.151-canary.2
#
# Fails (exit 1) when:
#   - the tag is not vX.Y.Z or vX.Y.Z-channel.N;
#   - module.prop and module/module.prop differ in version= or versionCode=;
#   - a stable tag differs from module/module.prop version=;
#   - Cargo.toml [package] version or the ihateadsd entry in Cargo.lock differs from
#     module/module.prop version= (the daemon reports that version);
#   - a canary tag whose X.Y.Z differs from module/module.prop version= (it would ship a build
#     named after a newer version with the previous version's code);
#   - versionCode is not higher than the one of the newest earlier stable tag
#     (managers compare versionCode only, so an equal or lower code is never offered).
# Warns only (exit 0):
#   - update.json does not point at module.prop (it is normally bumped right after a release);
#   - no earlier stable tag can be read (shallow clone).
#
# Canary versionCode: the package step ships versionCode - 1 for a canary, so the stable build of
# the same version is still offered as an update. With consecutive stable codes this equals the
# previous stable's code; managers then see both as the same version. The in-app updater accepts
# an equal code when the tag is a newer version (canary.1 -> canary.2, stable -> next canary), so
# canary-channel updates work without a new versionCode scheme.
#
# IHATEADS_REPO_ROOT overrides the repository root (tests).

ROOT="${IHATEADS_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
TAG="$1"
FAILED=0

fail() { echo "ERROR: $*" >&2; FAILED=1; }
warn() {
    if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::warning::$*"; else echo "WARNING: $*" >&2; fi
}
prop() { sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1 | tr -d '\r'; }
json_val() { sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p" "$1" 2>/dev/null | head -n 1; }

if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?$'; then
    echo "ERROR: invalid release tag '$TAG' (expected vX.Y.Z or vX.Y.Z-channel.N)" >&2
    exit 1
fi
BASE="${TAG%%-*}"

MOD_VER="$(prop "$ROOT/module/module.prop" version)"
MOD_CODE="$(prop "$ROOT/module/module.prop" versionCode)"
TOP_VER="$(prop "$ROOT/module.prop" version)"
TOP_CODE="$(prop "$ROOT/module.prop" versionCode)"

case "$MOD_CODE" in ''|*[!0-9]*) fail "module/module.prop versionCode='$MOD_CODE' is not a number" ;; esac
[ "$TOP_VER" = "$MOD_VER" ] || fail "module.prop version=$TOP_VER differs from module/module.prop version=$MOD_VER"
[ "$TOP_CODE" = "$MOD_CODE" ] || fail "module.prop versionCode=$TOP_CODE differs from module/module.prop versionCode=$MOD_CODE"

# The daemon's --version, startup log and exports use the crate version.
if [ -f "$ROOT/Cargo.toml" ]; then
    CARGO_VER="$(awk '/^\[/ { p = ($0 == "[package]") } p && /^version[[:space:]]*=/ { gsub(/.*=[[:space:]]*"|".*/, ""); print; exit }' "$ROOT/Cargo.toml")"
    [ "$CARGO_VER" = "${MOD_VER#v}" ] || fail "Cargo.toml version=$CARGO_VER differs from module/module.prop version=$MOD_VER"
fi
if [ -f "$ROOT/Cargo.lock" ]; then
    LOCK_VER="$(awk '/^name = "ihateadsd"$/ { f = 1; next } f && /^version = / { gsub(/.*= "|".*/, ""); print; exit }' "$ROOT/Cargo.lock")"
    [ "$LOCK_VER" = "${MOD_VER#v}" ] || fail "Cargo.lock ihateadsd version=$LOCK_VER differs from module/module.prop version=$MOD_VER"
fi

if [ "$TAG" = "$BASE" ]; then
    [ "$TAG" = "$MOD_VER" ] || fail "tag $TAG does not match module/module.prop version=$MOD_VER"
else
    [ "$BASE" = "$MOD_VER" ] || fail "canary tag $TAG is not based on module/module.prop version=$MOD_VER (bump the version first)"
fi

# Newest stable tag below this version (by version order), and its versionCode.
PREV=""
if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    PREV="$( (git -C "$ROOT" tag -l 'v*'; echo "$BASE") | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' \
        | sort -u -t. -k1.2,1n -k2,2n -k3,3n | awk -v b="$BASE" '$0 == b { print p; exit } { p = $0 }')"
fi
if [ -z "$PREV" ]; then
    warn "no earlier stable tag found; versionCode increase not checked"
else
    PREV_CODE="$(git -C "$ROOT" show "$PREV:module/module.prop" 2>/dev/null | sed -n 's/^versionCode=//p' | head -n 1 | tr -d '\r')"
    case "$PREV_CODE" in
        ''|*[!0-9]*) warn "could not read versionCode of $PREV" ;;
        *)
            case "$MOD_CODE" in
                ''|*[!0-9]*) ;;
                *) [ "$MOD_CODE" -gt "$PREV_CODE" ] \
                    || fail "versionCode $MOD_CODE is not higher than $PREV_CODE of the previous stable release $PREV" ;;
            esac
            ;;
    esac
fi

if [ -f "$ROOT/update.json" ]; then
    UJ_VER="$(json_val "$ROOT/update.json" version)"
    UJ_CODE="$(json_val "$ROOT/update.json" versionCode)"
    case "$UJ_CODE" in
        ''|*[!0-9]*) warn "update.json has no numeric versionCode" ;;
        *)
            if [ "$UJ_VER" != "$MOD_VER" ] || [ "$UJ_CODE" != "$MOD_CODE" ]; then
                warn "update.json ($UJ_VER / $UJ_CODE) does not match module.prop ($MOD_VER / $MOD_CODE); bump it after the release"
            fi
            case "$MOD_CODE" in
                ''|*[!0-9]*) ;;
                *) [ "$UJ_CODE" -le "$MOD_CODE" ] || warn "update.json versionCode $UJ_CODE is higher than module.prop $MOD_CODE" ;;
            esac
            ;;
    esac
    # The zip URL is edited by hand: it must be the release asset of the version it names.
    UJ_ZIP="$(json_val "$ROOT/update.json" zipUrl)"
    if [ -n "$UJ_VER" ]; then
        _want_zip="https://github.com/ash-iir/ihateads/releases/download/${UJ_VER}/ihateads-${UJ_VER}-universal.zip"
        [ "$UJ_ZIP" = "$_want_zip" ] || fail "update.json zipUrl is not the ${UJ_VER} release zip: $UJ_ZIP"
    fi
fi

# Managers show update.json's changelog: a short file with the newest entry only. It is
# bumped together with update.json after the release, so it must match update.json.
if [ -f "$ROOT/changelog-latest.md" ] && [ -f "$ROOT/update.json" ]; then
    _cl_head="$(head -n 1 "$ROOT/changelog-latest.md")"
    _uj="$(json_val "$ROOT/update.json" version)"
    _cl_want="## [${_uj#v}]"
    [ "$_cl_head" = "$_cl_want" ] || fail "changelog-latest.md starts with '$_cl_head', not '$_cl_want' (update.json $_uj)"
fi

[ "$FAILED" -eq 0 ] && echo "release checks passed for $TAG (versionCode $MOD_CODE${PREV:+, previous stable $PREV})"
exit "$FAILED"
