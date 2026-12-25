#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds Root CA system trust installer (post-fs-data + live zero-reboot propagation)
# Supports Android 10-13 (/system/etc/security/cacerts) and Android 14-17+ Conscrypt APEX
# (/apex/com.android.conscrypt/cacerts) via clean per-namespace tmpfs injection + SELinux context,
# plus /data/misc/user/0/cacerts-added/ sync for Chrome/Conscrypt.
#
# v1.0.127: also puts the user's own CAs into the same system store (same tmpfs, same union
# copy): every certificate added in the WebUI (<data dir>/custom_cacerts/<hash>.N) and, with
# "trust_user_certs": true, every certificate the user installed in Android Settings
# (/data/misc/user/<user id>/cacerts-added). The names IHateAds put into the system store are
# kept in <data dir>/cacerts_injected.list, so turning the setting off, removing a CA, disabling
# or uninstalling the module takes out only those; the user stores themselves are never changed.

#
# Usage:
#   cacert.sh            inject (or, when CA trust is off, remove what IHateAds injected)
#   cacert.sh --remove   remove IHateAds's CA + CT changes from every namespace (live toggle)
#   cacert.sh --status   read-only report (CA trust setting, where the IHateAds CA is present)
#   (a --remove with custom / user CAs still wanted removes only the IHateAds CA, CT changes,
#   and keeps injecting those CAs)
#   cacert.sh --phase2   internal: detached tail of an injection run
#
# Issue #17: "system_ca_trust": false in config.json (or the file <data dir>/disable_ca)
# turns ALL of this off: no injection, no tmpfs mounts, no Certificate Transparency change.
# Leftovers from an earlier run are removed non-destructively (other modules' CAs stay).

DATA_DIR="${IHATEADS_DATA_DIR:-/data/adb/ihateads}"   # overridable for off-device tests only
DATA_CACERTS="${DATA_DIR}/cacerts"
CONFIG_FILE="${DATA_DIR}/config.json"
CA_DISABLE_FLAG="${DATA_DIR}/disable_ca"
SYS_CACERTS="/system/etc/security/cacerts"
APEX_CACERTS="/apex/com.android.conscrypt/cacerts"
USER_CACERTS="${IHATEADS_USER_CACERTS:-/data/misc/user/0/cacerts-added}"
# v1.0.127: custom CAs (WebUI) and the Android user stores of every user (trust_user_certs).
CUSTOM_CACERTS="${DATA_DIR}/custom_cacerts"
USER_MISC_ROOT="${IHATEADS_USER_MISC:-/data/misc/user}"   # overridable for off-device tests only
INJECTED_LIST="${DATA_DIR}/cacerts_injected.list"
DROPPED_LIST="${DATA_DIR}/cacerts_dropped.list"
CT_DIR="/data/misc/keychain/ct"
SELINUX_CTX="u:object_r:system_file:s0"
RUN_DIR="${IHATEADS_RUN_DIR:-/dev}"   # overridable for off-device tests only
# Per-run staging directory (finding 5): overlapping runs never share or wipe each other's
# stage. A run lock serializes runs, including the detached phase 2.
STAGE_BASE="${RUN_DIR}/.ihateads_cacerts_stage"
TMP_STAGE="${STAGE_BASE}.$$"
LOCK_DIR="${RUN_DIR}/.ihateads_ca.lock"
LOCK_HANDED=0
# Name of the IHateAds CA (subject hash), also used by supervise.sh / uninstall.sh.
IHA_CA_DEFAULT="5047564e.0"
# Opt-out: this file brings back the old behaviour of never touching Zygisk-Next zygote
# namespaces (comm *zygote_next* / *_zygote_native*).
ZN_SKIP_FLAG="${DATA_DIR}/skip_zygisk_ns"

is_zn_zygote_comm() {
    case "$1" in
        *zygote_next*|*_zygote_native*) return 0 ;;
    esac
    return 1
}

# PIDs of Zygisk-Next style zygotes (their names are not fixed, so pidof cannot find them).
zn_zygote_pids() {
    # One grep over every comm (was: a cat per process).
    for _zc in $(grep -lE 'zygote_next|_zygote_native' /proc/[0-9]*/comm 2>/dev/null); do
        _zpid="${_zc#/proc/}"
        echo "${_zpid%/comm}"
    done
}

log() {
    echo "[ihateads-cacert] $(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'boot') $*"
}

release_lock() {
    [ "$LOCK_HANDED" -eq 1 ] && return 0
    rm -f "$LOCK_DIR.pid" 2>/dev/null
    rmdir "$LOCK_DIR" 2>/dev/null
}

# v1.0.128: the lock owner's pid lives next to the lock dir, so a run that was killed (e.g. the
# daemon's timeout) never makes the next Apply wait for the 3-minute stale-lock rule.
lock_owner_gone() {
    _lo="$(cat "$LOCK_DIR.pid" 2>/dev/null)"
    case "$_lo" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_lo" != "$$" ] && ! kill -0 "$_lo" 2>/dev/null
}

# $1 = max tries (0.5 s each); default 90 (45 s).
acquire_lock() {
    _n=0
    _max="${1:-90}"
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        # A run that was killed leaves the lock behind; phase 2 touches it while it works,
        # so a lock untouched for 3 minutes is stale.
        if lock_owner_gone || [ -n "$(find "$LOCK_DIR" -maxdepth 0 -mmin +3 2>/dev/null)" ]; then
            # continue only when the break worked: never spin without sleep
            rm -f "$LOCK_DIR.pid" 2>/dev/null
            rmdir "$LOCK_DIR" 2>/dev/null && continue
        fi
        _n=$((_n + 1))
        [ "$_n" -ge "$_max" ] && return 1
        sleep 0.5 2>/dev/null || sleep 1
    done
    echo "$$" > "$LOCK_DIR.pid" 2>/dev/null
    return 0
}

# v1.0.128: progress of a run for the WebUI (GET /api/certs): "<done> <total>" namespaces.
PROGRESS_FILE="${RUN_DIR}/.ihateads_ca_progress"
set_progress() {
    echo "$1 $2" > "$PROGRESS_FILE.$$" 2>/dev/null && mv -f "$PROGRESS_FILE.$$" "$PROGRESS_FILE" 2>/dev/null
}

# v1.0.128: one PID per distinct mount namespace, as "<inode> <pid>" lines, from ONE stat call
# (was: a readlink + cat per process, ~1000 processes, which made Apply take minutes).
# Falls back to readlink when stat cannot print inodes.
unique_ns_pids() {
    _ul="$(stat -L -c '%i %n' /proc/[0-9]*/ns/mnt 2>/dev/null)"
    if [ -n "$_ul" ]; then
        echo "$_ul" | awk '{ p = $2; sub("^/proc/", "", p); sub("/ns/mnt$", "", p); if ($1 ~ /^[0-9]+$/ && p ~ /^[0-9]+$/ && !seen[$1]++) print $1, p }'
        return 0
    fi
    for _np in /proc/[0-9]*/ns/mnt; do
        _l="$(readlink "$_np" 2>/dev/null)" || continue
        _l="${_l#mnt:[}"; _l="${_l%]}"
        _p="${_np#/proc/}"; _p="${_p%/ns/mnt}"
        echo "$_l $_p"
    done | awk '!seen[$1]++'
}

# Issue: the CT overlay cleanup must never take off another module's mount on the CT dir.
# IHateAds's tmpfs is an empty, read-only, mode 555 tmpfs with the plain source name "tmpfs",
# so every app's mountinfo shows nothing that names the module (issue #28). Only such an empty
# overlay, or one named "ihateads_ct" (v1.0.119 - v1.0.133), is ever unmounted, and only from
# the top of the mount stack. Shared as text so it also runs inside other namespaces (nsenter sh -c).
CT_FN="$(cat <<'CTFN_EOF'
# Owner of the TOP mount on the CT dir in this namespace: ours (IHateAds tmpfs, source name
# ihateads_ct), legacy (IHateAds tmpfs from <= v1.0.118: unnamed, ro, mode 555 - only counted
# as ours while it is empty), foreign (another module / the system) or none.
ct_owner() {
    awk -v m="/data/misc/keychain/ct" '
    $5 == m {
        f = ""; s = ""; so = "";
        for (i = 7; i <= NF; i++) if ($i == "-") { f = $(i + 1); s = $(i + 2); so = $(i + 3); break }
        t = "foreign";
        if (f == "tmpfs" && s == "ihateads_ct") t = "ours";
        else if (f == "tmpfs" && s == "tmpfs" && so ~ /(^|,)mode=0?555(,|$)/ && $6 ~ /^ro(,|$)/) t = "legacy";
        n++; id[n] = $1; par[n] = $2; typ[n] = t;
    }
    END {
        top = "none";
        for (a = 1; a <= n; a++) {
            covered = 0;
            for (b = 1; b <= n; b++) if (b != a && par[b] == id[a]) covered = 1;
            if (!covered) top = typ[a];
        }
        print top;
    }' /proc/self/mountinfo 2>/dev/null
}
# Unmount only IHateAds's own CT overlay(s) from the top of the stack; anything another
# module mounted there (or under ours) stays. Returns 0 when something was unmounted.
ct_unmount_ours() {
    _ctd=1
    while :; do
        case "$(ct_owner)" in
            ours) ;;
            legacy) [ -z "$(ls -A /data/misc/keychain/ct 2>/dev/null)" ] || break ;;
            *) break ;;
        esac
        umount -l /data/misc/keychain/ct 2>/dev/null || break
        _ctd=0
    done
    return "$_ctd"
}
CTFN_EOF
)"
eval "$CT_FN"

# Check whether any custom *.0 Root CA certificate exists
has_custom_certs() {
    for f in "$DATA_CACERTS"/*.0; do
        [ -f "$f" ] && return 0
    done
    return 1
}

# Pure POSIX awk top-level JSON scalar reader (same as iptables.sh: brace depth == 1, so
# nested keys and strings inside userscripts never match). Prints nothing when absent.
json_get_top_scalar() {
    key="$1"
    [ -f "$CONFIG_FILE" ] || return 0
    awk -v target="$key" '
    BEGIN { depth = 0; content = ""; }
    { content = content $0 " "; }
    END {
        n = length(content);
        i = 1;
        while (i <= n) {
            c = substr(content, i, 1);
            if (c == "\"") {
                j = i + 1;
                s = "";
                while (j <= n) {
                    cj = substr(content, j, 1);
                    if (cj == "\\") { j += 2; continue; }
                    if (cj == "\"") { break; }
                    s = s cj;
                    j++;
                }
                i = j + 1;
                if (depth == 1 && s == target) {
                    while (i <= n && substr(content, i, 1) ~ /[ \t\r\n]/) i++;
                    if (substr(content, i, 1) == ":") {
                        i++;
                        while (i <= n && substr(content, i, 1) ~ /[ \t\r\n]/) i++;
                        val = "";
                        while (i <= n && substr(content, i, 1) ~ /[A-Za-z0-9_.-]/) {
                            val = val substr(content, i, 1);
                            i++;
                        }
                        print val;
                        exit 0;
                    }
                }
                continue;
            }
            if (c == "{") depth++;
            else if (c == "}") depth--;
            i++;
        }
    }' "$CONFIG_FILE" 2>/dev/null
}

# Issue #17: 0 = inject the CA (default, also when config.json is missing / unreadable),
# 1 = CA trust turned off ("system_ca_trust": false, or the disable_ca file exists).
ca_trust_enabled() {
    [ -e "$CA_DISABLE_FLAG" ] && return 1
    [ "$(json_get_top_scalar system_ca_trust)" = "false" ] && return 1
    return 0
}

# v1.0.127: "trust_user_certs": true = also trust the CAs in Android's user stores (default off).
user_trust_enabled() {
    [ "$(json_get_top_scalar trust_user_certs)" = "true" ]
}

# <8 hex>.<n>: the only file names taken from the custom / user stores.
is_store_name() {
    case "$1" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].[0-9]|\
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].[0-9][0-9]|\
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].[0-9][0-9][0-9]) return 0 ;;
    esac
    return 1
}

# True when $1 has the same content as one of the IHateAds CA files (synced into the user store
# for Chrome; never treated as a user CA).
is_iha_cert_file() {
    for _ic in "$DATA_CACERTS"/*.0; do
        [ -f "$_ic" ] || continue
        cmp -s "$1" "$_ic" 2>/dev/null && return 0
    done
    return 1
}

# Source files of the extra CAs to trust, one path per line: the custom CA folder, then (with
# trust_user_certs) every user's cacerts-added. IHateAds's own CA is never listed.
extra_sources() {
    for _xf in "$CUSTOM_CACERTS"/*; do
        [ -f "$_xf" ] || continue
        is_store_name "${_xf##*/}" || continue
        echo "$_xf"
    done
    user_trust_enabled || return 0
    for _xf in "$USER_MISC_ROOT"/*/cacerts-added/*; do
        [ -f "$_xf" ] || continue
        is_store_name "${_xf##*/}" || continue
        is_iha_cert_file "$_xf" && continue
        echo "$_xf"
    done
}

extras_wanted() {
    [ -n "$(extra_sources | head -n 1)" ]
}

# Names in a list file (one per line), space separated; nothing when the file is missing.
read_names() {
    [ -f "$1" ] || return 0
    _rn=""
    while IFS= read -r _l || [ -n "$_l" ]; do
        is_store_name "$_l" || continue
        case " $_rn " in *" $_l "*) ;; *) _rn="$_rn $_l" ;; esac
    done < "$1"
    echo "$_rn"
}

write_names() {
    _wf="$1"; shift
    _wt="${_wf}.tmp.$$"
    : > "$_wt" 2>/dev/null || return 0
    for _wn in "$@"; do
        echo "$_wn" >> "$_wt"
    done
    mv -f "$_wt" "$_wf" 2>/dev/null
}

# Copy every extra CA into the stage dir $1 under a free <hash>.N name (a different certificate
# with the same subject hash, e.g. a system root, keeps its name and ours moves to .1, .2, ...).
# A certificate that is already in the stage with the same content is not added twice. Prints the
# names this run added (the names IHateAds owns in the system store).
plan_extras() {
    _stage="$1"
    _added=""
    for _src in $(extra_sources); do
        _nm="${_src##*/}"
        _base="${_nm%.*}"
        _i=0
        while [ "$_i" -lt 100 ]; do
            _t="$_stage/$_base.$_i"
            if [ -e "$_t" ]; then
                cmp -s "$_src" "$_t" 2>/dev/null && break
                _i=$((_i + 1))
                continue
            fi
            cp -f "$_src" "$_t" 2>/dev/null && _added="$_added $_base.$_i"
            break
        done
    done
    echo "$_added"
}

# Names of the IHateAds CA files (*.0) to remove: the default hash plus whatever is exported.
iha_cert_names() {
    _names="$IHA_CA_DEFAULT"
    for _c in "$DATA_CACERTS"/*.0; do
        [ -f "$_c" ] || continue
        _cn="${_c##*/}"
        case " $_names " in *" $_cn "*) ;; *) _names="$_names $_cn" ;; esac
    done
    echo "$_names"
}

# Runs INSIDE a mount namespace: $1 IHateAds cert names, $2 stock APEX store, $3 other modules'
# cert names. Non-destructive (reuses the supervise.sh / uninstall.sh deactivate rules, but only
# touches what IHateAds put there):
#  - CT: unmounts only IHateAds's own overlay (tmpfs named ihateads_ct, top of the stack).
#  - cacerts tmpfs: only a store that holds an IHateAds cert is touched; the cert is removed and
#    the tmpfs is unmounted only when nothing foreign remains (APEX: every remaining file is in
#    the stock store and no other module's CA is there). /system (Android <= 13) has no stock
#    copy to compare with, so that tmpfs stays mounted, now without the IHateAds CA.
# Exit 10 = something was changed, 0 = nothing to do.
NS_REMOVE_SCRIPT='
iha="$1"; stock="$2"; other="$3"; did=0
ct_unmount_ours && did=1
for mp in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
    grep -Eq " $mp .* - tmpfs " /proc/self/mountinfo 2>/dev/null || continue
    ours=0
    for c in $iha; do
        [ -f "$mp/$c" ] && ours=1
    done
    [ "$ours" -eq 1 ] || continue
    for c in $iha; do
        rm -f "$mp/$c" 2>/dev/null && did=1
    done
    keep_tmpfs=0
    for c in $other; do
        if [ -f "$mp/$c" ]; then
            keep_tmpfs=1
            break
        fi
    done
    if [ "$mp" = "/system/etc/security/cacerts" ]; then
        keep_tmpfs=1
    elif [ "$keep_tmpfs" -eq 0 ]; then
        if [ -n "$stock" ] && [ -d "$stock" ]; then
            for f in "$mp"/*; do
                [ -f "$f" ] || continue
                if [ ! -e "$stock/${f##*/}" ]; then
                    keep_tmpfs=1
                    break
                fi
            done
        else
            keep_tmpfs=1
        fi
    fi
    if [ "$keep_tmpfs" -eq 0 ]; then
        while grep -Eq " $mp .* - tmpfs " /proc/self/mountinfo 2>/dev/null; do
            umount -l "$mp" 2>/dev/null || break
        done
    fi
done
[ "$did" -eq 1 ] && exit 10
exit 0
'

# Remove everything IHateAds injected. $1 = 1: scan every mount namespace; 0: init, zygotes,
# system_server and browsers first, and the full scan only when one of them still had it
# (the normal case at boot with CA trust off: nothing mounted yet, so this stays fast).
remove_ca_trust() {
    _full="$1"
    _iha_own="$(iha_cert_names)"
    _iha="$_iha_own"
    # $2 = 1: also take out the custom / user CAs IHateAds put into the system store (the user
    # stores themselves are never touched).
    if [ "${2:-1}" = "1" ]; then
        for _xn in $(read_names "$INJECTED_LIST") $(read_names "$DROPPED_LIST"); do
            case " $_iha " in *" $_xn "*) ;; *) _iha="$_iha $_xn" ;; esac
        done
    fi
    _removed=0

    # 1. User store (Chrome / Conscrypt user-added roots): only IHateAds's own files.
    if [ -d "$USER_CACERTS" ]; then
        for _c in $_iha_own; do
            if [ -f "$USER_CACERTS/$_c" ]; then
                rm -f "$USER_CACERTS/$_c" 2>/dev/null && _removed=1
            fi
        done
    fi

    # 2. Certificate Transparency flags: restore Android's default only where IHateAds set them
    #    ("false"); device_config needs system_server, i.e. a booted system.
    if command -v device_config >/dev/null 2>&1 && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
        for _flag in com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled \
            CertificateTransparencyLogList__service_enabled; do
            if [ "$(device_config get network_security "$_flag" 2>/dev/null)" = "false" ]; then
                device_config delete network_security "$_flag" >/dev/null 2>&1 && _removed=1
            fi
        done
    fi

    # 3. tmpfs overlays (cacerts stores + CT dir) in every namespace that has one.
    _stock=""
    for _cand in /apex/com.android.conscrypt@*/cacerts; do
        [ -d "$_cand" ] || continue
        _cnt="$(ls -1 "$_cand" 2>/dev/null | wc -l | tr -d ' ')"
        if [ "${_cnt:-0}" -ge 50 ] 2>/dev/null; then
            _stock="$_cand"
            break
        fi
    done
    _other=""
    for _mc in /data/adb/modules/*/system/etc/security/cacerts/*.[0-9]*; do
        [ -f "$_mc" ] || continue
        case "$_mc" in */modules/ihateads/*) continue ;; esac
        _mn="${_mc##*/}"
        case " $_other " in *" $_mn "*) ;; *) _other="$_other $_mn" ;; esac
    done

    if command -v nsenter >/dev/null 2>&1; then
        _seen=""
        _crit="1"
        for _pn in zygote zygote64 webview_zygote usap32 usap64 zn-nsdaemon system_server $BROWSER_PKGS; do
            for _p in $(pidof "$_pn" 2>/dev/null || true); do
                _crit="$_crit $_p"
            done
        done
        _crit="$_crit $(zn_zygote_pids)"
        _crit_hit=0
        for _pid in $_crit; do
            remove_ns_pid "$_pid" && _crit_hit=1
        done
        if [ "$_full" = "1" ] || [ "$_crit_hit" -eq 1 ]; then
            for _ns_path in /proc/[0-9]*/ns/mnt; do
                _pid="${_ns_path#/proc/}"; _pid="${_pid%/ns/mnt}"
                remove_ns_pid "$_pid" || true
            done
        fi
        [ "$_crit_hit" -eq 1 ] && _removed=1
        [ -n "$REMOVE_NS_HIT" ] && _removed=1
    else
        sh -c "$CT_FN
$NS_REMOVE_SCRIPT" sh "$_iha" "$_stock" "$_other" 2>/dev/null
        [ "$?" -eq 10 ] && _removed=1
    fi

    if [ "$_removed" -eq 1 ] && command -v am >/dev/null 2>&1 && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
        am broadcast -a android.security.action.TRUST_STORE_CHANGED >/dev/null 2>&1 || true
    fi
    if [ "$_removed" -eq 1 ]; then
        log "System CA trust is off: removed the IHateAds CA, its tmpfs overlays and CT changes."
    else
        log "System CA trust is off: nothing of IHateAds to remove."
    fi
    return 0
}

# Clean one namespace (by PID) once. Returns 0 when it changed something.
REMOVE_NS_HIT=""
remove_ns_pid() {
    _rp="$1"
    [ -r "/proc/$_rp/ns/mnt" ] || return 1
    grep -Eq ' (/data/misc/keychain/ct|/system/etc/security/cacerts|/apex/com\.android\.conscrypt/cacerts) .* - tmpfs ' "/proc/${_rp}/mountinfo" 2>/dev/null || return 1
    _rns="$(readlink "/proc/$_rp/ns/mnt" 2>/dev/null)" || return 1
    [ -n "$_rns" ] || return 1
    case " $_seen " in *" $_rns "*) return 1 ;; esac
    _seen="$_seen $_rns"
    touch "$LOCK_DIR" 2>/dev/null
    nsenter --mount="/proc/$_rp/ns/mnt" -- sh -c "$CT_FN
$NS_REMOVE_SCRIPT" sh "$_iha" "$_stock" "$_other" 2>/dev/null
    if [ "$?" -eq 10 ]; then
        REMOVE_NS_HIT=1
        return 0
    fi
    return 1
}

# Read-only report for on-device checks (never changes anything).
print_status() {
    if ca_trust_enabled; then echo "system_ca_trust=on"; else echo "system_ca_trust=off"; fi
    [ -e "$CA_DISABLE_FLAG" ] && echo "disable_ca_flag=present" || echo "disable_ca_flag=absent"
    _iha="$(iha_cert_names)"
    echo "iha_cert_names=$_iha"
    if user_trust_enabled; then echo "trust_user_certs=on"; else echo "trust_user_certs=off"; fi
    echo "custom_cacerts=$(ls -1 "$CUSTOM_CACERTS" 2>/dev/null | wc -l | tr -d ' ')"
    echo "extra_sources=$(extra_sources | wc -l | tr -d ' ')"
    _inj="$(read_names "$INJECTED_LIST")"
    echo "injected=${_inj:- none}"
    _drp="$(read_names "$DROPPED_LIST")"
    echo "dropped=${_drp:- none}"
    for _c in $_iha; do
        [ -f "$USER_CACERTS/$_c" ] && echo "user_store=$USER_CACERTS/$_c present"
    done
    for _pn in 1 $(pidof zygote64 2>/dev/null) $(pidof zygote 2>/dev/null) $(pidof system_server 2>/dev/null); do
        [ -r "/proc/$_pn/mountinfo" ] || continue
        _n="$(grep -Ec ' (/system/etc/security/cacerts|/apex/com\.android\.conscrypt/cacerts) .* - tmpfs ' "/proc/$_pn/mountinfo" 2>/dev/null)"
        _ct="$(grep -Ec " $CT_DIR .* - tmpfs " "/proc/$_pn/mountinfo" 2>/dev/null)"
        _have=""
        for _c in $_iha; do
            [ -f "/proc/$_pn/root$APEX_CACERTS/$_c" ] && _have="$_have apex:$_c"
            [ -f "/proc/$_pn/root$SYS_CACERTS/$_c" ] && _have="$_have system:$_c"
        done
        _xh=0
        for _c in $_inj; do
            [ -f "/proc/$_pn/root$APEX_CACERTS/$_c" ] || [ -f "/proc/$_pn/root$SYS_CACERTS/$_c" ] && _xh=$((_xh + 1))
        done
        echo "pid=$_pn comm=$(cat "/proc/$_pn/comm" 2>/dev/null) cacerts_tmpfs=${_n:-0} ct_tmpfs=${_ct:-0} iha_ca=${_have:- none} injected_present=$_xh"
    done
    if command -v nsenter >/dev/null 2>&1 && [ -r /proc/1/ns/mnt ]; then
        echo "ct_overlay_init=$(nsenter --mount=/proc/1/ns/mnt -- sh -c "$CT_FN
ct_owner" 2>/dev/null)"
    fi
    if command -v device_config >/dev/null 2>&1; then
        echo "ct_flag_default_enabled=$(device_config get network_security com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled 2>/dev/null)"
        echo "ct_flag_log_list_service=$(device_config get network_security CertificateTransparencyLogList__service_enabled 2>/dev/null)"
    fi
    return 0
}

BROWSER_PKGS="com.android.chrome com.chrome.beta com.chrome.dev com.chrome.canary com.brave.browser com.brave.browser_beta com.duckduckgo.mobile.android mark.via.gp net.quetta.browser com.heytap.browser com.sec.android.app.sbrowser com.microsoft.emmx com.opera.browser com.opera.mini.native com.vivaldi.browser com.kiwibrowser.browser com.yandex.browser com.UCMobile.intl com.mi.globalbrowser com.android.browser"

# Phase 2 of a run goes on only while what its stage was built for is still wanted.
stage_still_wanted() {
    if [ "$(cat "$TMP_STAGE/iha.flag" 2>/dev/null)" = "0" ]; then
        extras_wanted
    else
        ca_trust_enabled
    fi
}

# Off-device tests source this file for its functions only.
if [ -n "${IHATEADS_CACERT_LIB:-}" ]; then
    return 0 2>/dev/null || exit 0
fi

if [ "$1" = "--status" ]; then
    print_status
    exit 0
fi

# WANT_IHA=1: inject the IHateAds CA (+ CT changes). 0: system CA trust is off (or --remove).
WANT_IHA=1
if [ "$1" = "--remove" ] || { [ "$1" != "--phase2" ] && ! ca_trust_enabled; }; then
    WANT_IHA=0
fi
LOCK_HELD=0
NO_IHA_YET=0
if [ "$1" != "--phase2" ] && [ "$WANT_IHA" -eq 1 ] && ! has_custom_certs; then
    if ! extras_wanted && [ -z "$(read_names "$INJECTED_LIST")$(read_names "$DROPPED_LIST")" ]; then
        log "No custom Root CA (*.0) found in ${DATA_CACERTS}; skipping mount."
        exit 0
    fi
    # No IHateAds CA exported yet: only the custom / user CAs this time.
    WANT_IHA=0
    NO_IHA_YET=1
fi

# Issue #17: CA trust off (or an explicit --remove) -> no IHateAds CA, no CT change; only
# cleanup, unless custom / user CAs are still wanted (then those stay injected).
if [ "$1" != "--phase2" ] && [ "$WANT_IHA" -eq 0 ]; then
    _full=0
    [ "$1" = "--remove" ] && _full=1
    # Wait for a running injection (its phase 2 stops early once trust is off) for up to 3 min.
    if ! acquire_lock 360; then
        log "Another CA run is still working (lock busy); could not remove the IHateAds CA now."
        exit 1
    fi
    trap 'rm -f "$LOCK_DIR.pid" 2>/dev/null; rmdir "$LOCK_DIR" 2>/dev/null' EXIT
    trap 'exit 1' INT TERM HUP
    if extras_wanted; then
        [ "$NO_IHA_YET" -eq 1 ] || remove_ca_trust "$_full" 0
        LOCK_HELD=1
        log "Keeping the custom / user CAs in the system store."
    else
        remove_ca_trust "$_full" 1
        rm -f "$INJECTED_LIST" "$DROPPED_LIST" 2>/dev/null
        exit 0
    fi
fi

PHASE2=0
if [ "$1" = "--phase2" ]; then
    # Detached phase 2 of an earlier run: it already owns the lock and its stage.
    PHASE2=1
    TMP_STAGE="$2"
    case "$TMP_STAGE" in "$STAGE_BASE".[0-9]*) ;; *) exit 1 ;; esac
    [ -d "$TMP_STAGE" ] || { rm -f "$LOCK_DIR.pid" 2>/dev/null; rmdir "$LOCK_DIR" 2>/dev/null; exit 1; }
    HAS_APEX="$3"
    SEEN_NS="$4"
    echo "$$" > "$LOCK_DIR.pid" 2>/dev/null
    trap 'rm -rf "$TMP_STAGE" 2>/dev/null; rm -f "$LOCK_DIR.pid" 2>/dev/null; rmdir "$LOCK_DIR" 2>/dev/null' EXIT
    trap 'exit 1' INT TERM HUP
    WANT_IHA="$(cat "$TMP_STAGE/iha.flag" 2>/dev/null || echo 1)"
    WANT_NAMES="$(cat "$TMP_STAGE/want.list" 2>/dev/null)"
    DROP_NAMES="$(cat "$TMP_STAGE/drop.list" 2>/dev/null)"
    if ! stage_still_wanted; then
        log "Phase 2 cancelled: the CA settings changed."
        exit 0
    fi
else
    if [ "$LOCK_HELD" -eq 0 ]; then
        if ! acquire_lock "${IHATEADS_CA_LOCK_TRIES:-90}"; then
            log "Another CA injection run is still working (lock busy 45s); skipping this run."
            # The daemon's Apply must not report success for a run that did nothing.
            [ -n "${IHATEADS_CA_SYNC:-}" ] && exit 75
            exit 0
        fi
        # Trust may have been turned off while this run waited for the lock.
        if ! ca_trust_enabled; then
            release_lock
            log "System CA trust was turned off while waiting; not injecting."
            exit 0
        fi
    fi
    trap 'rm -rf "$TMP_STAGE" 2>/dev/null; release_lock' EXIT
    trap 'exit 1' INT TERM HUP
    # Stages of runs that were killed before cleaning up
    for old_stage in "$STAGE_BASE" "$STAGE_BASE".*; do
        [ -e "$old_stage" ] && [ "$old_stage" != "$TMP_STAGE" ] && rm -rf "$old_stage"
    done
fi

if [ "$PHASE2" -eq 0 ] && [ "$WANT_IHA" -eq 1 ]; then

# 0. Disable Android 16/17 Conscrypt default Certificate Transparency (CT) enforcement
# so locally-signed MITM leaf certs (0 SCTs) are not rejected with NOT_ENOUGH_SCTS.
if command -v device_config >/dev/null 2>&1; then
    device_config put network_security com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled false 2>/dev/null || true
    device_config put network_security CertificateTransparencyLogList__service_enabled false 2>/dev/null || true
fi

# Mount a clean, read-only, non-destructive tmpfs overlay over /data/misc/keychain/ct so
# system_server cannot recreate v3/log_list.ctfb and Conscrypt skips CT on MITM leaf certs.
# Never unmounts what another module put there: when a foreign overlay is mounted on the CT
# dir, ours goes on top of it, and removal only ever takes ours off again.
CT_MOUNT_SCRIPT="$CT_FN"'
ct=/data/misc/keychain/ct
case "$(ct_owner)" in
    legacy) exit 0 ;;
    # v1.0.119 - v1.0.133 named this overlay "ihateads_ct": swap it for a plain-named one.
    ours) umount -l "$ct" 2>/dev/null || exit 0 ;;
esac
mount -t tmpfs -o mode=0555,uid=0,gid=0 tmpfs "$ct" 2>/dev/null || exit 1
chcon u:object_r:keychain_data_file:s0 "$ct" 2>/dev/null
mount -o remount,ro,mode=0555,uid=0,gid=0 "$ct" 2>/dev/null
exit 0'
if [ -d "$CT_DIR" ]; then
    if command -v nsenter >/dev/null 2>&1 && [ -r /proc/1/ns/mnt ]; then
        nsenter --mount=/proc/1/ns/mnt -- sh -c "$CT_MOUNT_SCRIPT" 2>/dev/null || true
    else
        sh -c "$CT_MOUNT_SCRIPT" 2>/dev/null || true
    fi
fi

# 1. Sync custom CA(s) into /data/misc/user/0/cacerts-added/ (required by Chrome 158+ Root Store)
CHANGED=0
if [ -d "/data/misc/user/0" ]; then
    mkdir -p "$USER_CACERTS"
    chown 1000:1000 "$USER_CACERTS" 2>/dev/null || true
    chmod 0755 "$USER_CACERTS" 2>/dev/null || true
    for cert in "$DATA_CACERTS"/*.0; do
        [ -f "$cert" ] || continue
        name="$(basename "$cert")"
        if ! cmp -s "$cert" "$USER_CACERTS/$name" 2>/dev/null; then
            CHANGED=1
        fi
        cp -f "$cert" "$USER_CACERTS/$name"
        chown 1000:1000 "$USER_CACERTS/$name" 2>/dev/null || true
        chmod 0644 "$USER_CACERTS/$name" 2>/dev/null || true
        if command -v restorecon >/dev/null 2>&1; then
            restorecon "$USER_CACERTS/$name" 2>/dev/null || true
        elif command -v chcon >/dev/null 2>&1; then
            chcon u:object_r:misc_user_data_file:s0 "$USER_CACERTS/$name" 2>/dev/null || true
        fi
    done
    log "Synced IHateAds CA(s) into ${USER_CACERTS}"
fi

fi

# 2. Stage the trust store to mount: the UNION of
#    - the untouched versioned Conscrypt APEX store (or /system store before Android 14),
#    - the store currently live in init's namespace (PID 1), which carries CAs added by
#      other modules / MDM / the user (finding 3: they used to be dropped),
#    - the IHateAds CA(s) (ours win on a name clash).
#    At injection time each namespace's own current files are kept too (union again), so a
#    namespace never ends up trusting fewer roots than before.
# 0 when this Android reads the Conscrypt APEX CA store: SDK >= 34. Unknown SDK -> 0 (old
# behaviour). IHATEADS_SDK overrides getprop (off-device tests).
apex_store_used() {
    _sdk="${IHATEADS_SDK:-$(getprop ro.build.version.sdk 2>/dev/null)}"
    case "$_sdk" in ''|*[!0-9]*) return 0 ;; esac
    [ "$_sdk" -ge 34 ]
}

count_dir() {
    ls -1 "$1" 2>/dev/null | wc -l | tr -d ' '
}

if [ "$PHASE2" -eq 0 ]; then
    mkdir -p "$TMP_STAGE/apex" "$TMP_STAGE/system"

    APEX_SOURCE=""
    # Conscrypt reads its APEX store only on Android 14+ (TrustedCertificateStore.shouldUseApex):
    # an updated Conscrypt module on Android 11-13 ships the folder, but nothing reads it there.
    APEX_OK=1
    apex_store_used || APEX_OK=0
    [ "$APEX_OK" -eq 1 ] && for candidate in /apex/com.android.conscrypt@*/cacerts; do
        [ -d "$candidate" ] || continue
        cnt="$(count_dir "$candidate")"
        if [ "${cnt:-0}" -ge 50 ] 2>/dev/null; then
            APEX_SOURCE="$candidate"
            break
        fi
    done

    HAS_APEX=0
    if [ -n "$APEX_SOURCE" ] && [ -d "$APEX_SOURCE" ]; then
        cp -a "$APEX_SOURCE"/. "$TMP_STAGE/apex/" 2>/dev/null || cp -f "$APEX_SOURCE"/* "$TMP_STAGE/apex/" 2>/dev/null
        HAS_APEX=1
    elif [ "$APEX_OK" -eq 1 ] && [ -d "$APEX_CACERTS" ]; then
        apex_cnt="$(count_dir "$APEX_CACERTS")"
        if [ "${apex_cnt:-0}" -ge 50 ] 2>/dev/null; then
            cp -a "$APEX_CACERTS"/. "$TMP_STAGE/apex/" 2>/dev/null || cp -f "$APEX_CACERTS"/* "$TMP_STAGE/apex/" 2>/dev/null
            HAS_APEX=1
        fi
    fi

    if [ "$HAS_APEX" -eq 0 ] && [ -d "$SYS_CACERTS" ]; then
        cp -a "$SYS_CACERTS"/. "$TMP_STAGE/system/" 2>/dev/null || cp -f "$SYS_CACERTS"/* "$TMP_STAGE/system/" 2>/dev/null
    fi

    # Union with what init's namespace trusts right now (other modules' CAs)
    if [ "$HAS_APEX" -eq 1 ]; then
        LIVE_DIR="/proc/1/root${APEX_CACERTS}"
        STAGE_DIR="$TMP_STAGE/apex"
    else
        LIVE_DIR="/proc/1/root${SYS_CACERTS}"
        STAGE_DIR="$TMP_STAGE/system"
    fi
    # Names IHateAds injected earlier for custom / user CAs are planned again from scratch below,
    # so a CA that was removed is not carried over from the live store.
    OLD_INJ="$(read_names "$INJECTED_LIST")"
    OLD_DROP="$(read_names "$DROPPED_LIST")"
    SKIP_LIVE="$OLD_INJ $OLD_DROP"
    [ "$WANT_IHA" -eq 0 ] && SKIP_LIVE="$SKIP_LIVE $(iha_cert_names)"
    if [ -d "$LIVE_DIR" ]; then
        for f in "$LIVE_DIR"/*; do
            [ -f "$f" ] || continue
            case " $SKIP_LIVE " in *" ${f##*/} "*) continue ;; esac
            [ -e "$STAGE_DIR/${f##*/}" ] || cp -f "$f" "$STAGE_DIR/" 2>/dev/null
        done
    fi

    COUNT=0
    WANT_NAMES=""
    if [ "$WANT_IHA" -eq 1 ]; then
        for cert in "$DATA_CACERTS"/*.0; do
            [ -f "$cert" ] || continue
            name="$(basename "$cert")"
            [ "$HAS_APEX" -eq 1 ] && cp -f "$cert" "$TMP_STAGE/apex/$name"
            [ "$HAS_APEX" -eq 0 ] && [ -d "$SYS_CACERTS" ] && cp -f "$cert" "$TMP_STAGE/system/$name"
            WANT_NAMES="$WANT_NAMES $name"
            COUNT=$((COUNT + 1))
        done
    fi

    # v1.0.127: custom CAs (WebUI) + user-store CAs (trust_user_certs) on top.
    NEW_INJ="$(plan_extras "$STAGE_DIR")"
    WANT_NAMES="$WANT_NAMES $NEW_INJ"
    NEW_DROPPED=""
    for n in $OLD_INJ $OLD_DROP; do
        case " $NEW_INJ " in *" $n "*) continue ;; esac
        case " $NEW_DROPPED " in *" $n "*) ;; *) NEW_DROPPED="$NEW_DROPPED $n" ;; esac
    done
    DROP_NAMES="$NEW_DROPPED"
    [ "$WANT_IHA" -eq 0 ] && DROP_NAMES="$DROP_NAMES $(iha_cert_names)"
    if [ -n "$(echo $NEW_INJ)" ] || [ -f "$INJECTED_LIST" ]; then
        write_names "$INJECTED_LIST" $NEW_INJ
    fi
    if [ -n "$(echo $NEW_DROPPED)" ] || [ -f "$DROPPED_LIST" ]; then
        write_names "$DROPPED_LIST" $NEW_DROPPED
    fi
    XCOUNT="$(echo $NEW_INJ | wc -w | tr -d ' ')"
    echo "$WANT_NAMES" > "$TMP_STAGE/want.list"
    echo "$DROP_NAMES" > "$TMP_STAGE/drop.list"
    echo "$WANT_IHA" > "$TMP_STAGE/iha.flag"

    chown -R 0:0 "$TMP_STAGE" 2>/dev/null || true
    chmod 0755 "$TMP_STAGE" "$TMP_STAGE/apex" "$TMP_STAGE/system" 2>/dev/null || true
    chmod 0644 "$TMP_STAGE/apex"/* "$TMP_STAGE/system"/* 2>/dev/null || true
    if command -v chcon >/dev/null 2>&1; then
        chcon -R "$SELINUX_CTX" "$TMP_STAGE" 2>/dev/null || true
    fi
fi

STAGE_APEX_COUNT="$(count_dir "$TMP_STAGE/apex")"
STAGE_SYS_COUNT="$(count_dir "$TMP_STAGE/system")"

# A namespace is done when it has every wanted cert (IHateAds CA + custom / user CAs, same
# content as the stage), none of the dropped ones, AND at least as many entries as the stage
# (finding 5: a partial store left by an interrupted run is repaired).
ns_has_all_certs() {
    target_pid="$1"
    target_dir="$2"
    stage_sub="$3"
    min_count="$4"
    [ -d "$target_dir" ] || return 0
    for name in $WANT_NAMES; do
        cmp -s "$TMP_STAGE/$stage_sub/$name" "/proc/${target_pid}/root${target_dir}/${name}" 2>/dev/null || return 1
    done
    for name in $DROP_NAMES; do
        [ -e "$TMP_STAGE/$stage_sub/$name" ] && continue
        [ -e "/proc/${target_pid}/root${target_dir}/${name}" ] && return 1
    done
    if [ -n "$min_count" ] && [ "$min_count" -gt 0 ] 2>/dev/null; then
        have="$(count_dir "/proc/${target_pid}/root${target_dir}")"
        [ "${have:-0}" -ge "$min_count" ] 2>/dev/null || return 1
    fi
    return 0
}

# Check if any custom *.0 filename exists in target_dir (used to unmount stale SYS_CACERTS when HAS_APEX=1)
ns_has_any_cert_file() {
    target_pid="$1"
    target_dir="$2"
    [ -d "$target_dir" ] || return 1
    for cert in "$DATA_CACERTS"/*.0; do
        [ -f "$cert" ] || continue
        name="$(basename "$cert")"
        [ -f "/proc/${target_pid}/root${target_dir}/${name}" ] && return 0
    done
    return 1
}

# Runs INSIDE the target mount namespace: $1 stage dir, $2 store dir, $3 SELinux ctx, $4 keep dir,
# $5 names IHateAds injected earlier and no longer wants (dropped unless the stage has them).
# Keeps every other file the namespace trusts now, mounts a fresh tmpfs, puts back kept files,
# then the stage on top (union; never fewer entries than before, except our dropped ones).
# v1.0.128: only the files the stage does not have are kept aside (the stage wins on a name
# clash anyway), so a normal namespace copies nothing twice.
NS_INJECT_SCRIPT='
stage="$1"; dir="$2"; ctx="$3"; keep="$4"; drop="$5"
rm -rf "$keep"; mkdir -p "$keep" || exit 1
for f in "$dir"/*; do
    [ -f "$f" ] || continue
    n="${f##*/}"
    [ -e "$stage/$n" ] && continue
    case " $drop " in *" $n "*) continue ;; esac
    cp -af "$f" "$keep/" 2>/dev/null
done
while grep -q " $dir " /proc/self/mountinfo 2>/dev/null; do
    umount -l "$dir" 2>/dev/null || break
done
if ! mount -t tmpfs -o mode=0755,uid=0,gid=0 tmpfs "$dir" 2>/dev/null; then
    rm -rf "$keep"; exit 1
fi
if ! cp -af "$stage/." "$dir/" 2>/dev/null; then
    rm -rf "$keep"; exit 1
fi
cp -af "$keep/." "$dir/" 2>/dev/null
rm -rf "$keep"
chown -R 0:0 "$dir" 2>/dev/null
chmod 0755 "$dir"
chmod 0644 "$dir"/* 2>/dev/null
chcon -R "$ctx" "$dir" 2>/dev/null
exit 0
'

ns_inject_store() {
    target_pid="$1"; store="$2"; stage_sub="$3"
    nsenter --mount="/proc/$target_pid/ns/mnt" -- sh -c "$NS_INJECT_SCRIPT" sh \
        "$TMP_STAGE/$stage_sub" "$store" "$SELINUX_CTX" "/dev/.ihateads_ca_keep.$$.$target_pid" "$DROP_NAMES" 2>/dev/null
}

# Inject the union store into a specific mount namespace (by PID)
inject_ns() {
    target_pid="$1"
    [ -r "/proc/$target_pid/ns/mnt" ] || return 1

    if [ "$HAS_APEX" -eq 1 ] && ! ns_has_all_certs "$target_pid" "$APEX_CACERTS" apex "$STAGE_APEX_COUNT"; then
        ns_inject_store "$target_pid" "$APEX_CACERTS" apex && CHANGED=1
    fi

    if [ "$HAS_APEX" -eq 1 ]; then
        if [ -d "$SYS_CACERTS" ] && ns_has_any_cert_file "$target_pid" "$SYS_CACERTS"; then
            while nsenter --mount="/proc/$target_pid/ns/mnt" -- grep -q " $SYS_CACERTS " /proc/self/mountinfo 2>/dev/null; do
                nsenter --mount="/proc/$target_pid/ns/mnt" -- umount -l "$SYS_CACERTS" 2>/dev/null || break
            done
        fi
    elif [ -d "$SYS_CACERTS" ] && ! ns_has_all_certs "$target_pid" "$SYS_CACERTS" system "$STAGE_SYS_COUNT"; then
        ns_inject_store "$target_pid" "$SYS_CACERTS" system && CHANGED=1
    fi
    return 0
}

# Fallback direct mount in current namespace when nsenter is unavailable (e.g. early post-fs-data)
inject_current_ns() {
    if [ "$HAS_APEX" -eq 0 ] && [ -d "$SYS_CACERTS" ]; then
        sh -c "$NS_INJECT_SCRIPT" sh "$TMP_STAGE/system" "$SYS_CACERTS" "$SELINUX_CTX" "/dev/.ihateads_ca_keep.$$" "$DROP_NAMES" 2>/dev/null
    fi
    if [ "$HAS_APEX" -eq 1 ] && [ -d "$APEX_CACERTS" ]; then
        sh -c "$NS_INJECT_SCRIPT" sh "$TMP_STAGE/apex" "$APEX_CACERTS" "$SELINUX_CTX" "/dev/.ihateads_ca_keep.$$" "$DROP_NAMES" 2>/dev/null
    fi
}

refresh_trust_and_browsers() {
    if [ "$CHANGED" -eq 1 ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
        am broadcast -a android.security.action.TRUST_STORE_CHANGED >/dev/null 2>&1 || true
        for pkg in $BROWSER_PKGS; do
            if pidof "$pkg" >/dev/null 2>&1; then
                am force-stop "$pkg" >/dev/null 2>&1 || true
            fi
        done
        log "Reloaded trust store and refreshed running browsers after CA update."
    fi
}

SEEN_NS="${SEEN_NS:-}"
NS_COUNT=0

inject_pid_if_unseen() {
    _pid="$1"
    _ns_path="/proc/${_pid}/ns/mnt"
    [ -r "$_ns_path" ] || return 1
    _comm="$(cat "/proc/${_pid}/comm" 2>/dev/null || true)"
    if is_zn_zygote_comm "$_comm"; then
        # Zygisk-Next style zygote helpers used to be skipped outright (no recorded reason, the
        # skip predates the git history), so apps forked from them lacked the CA until a reboot
        # (REVIEW #4 / QA M7). Inject now, but only into a namespace whose CA store is already
        # set up (never a half-built early-boot one), with the same union copy as every other
        # namespace (nothing it trusts is dropped). <data>/skip_zygisk_ns restores the old skip.
        [ -e "$ZN_SKIP_FLAG" ] && return 1
        if [ "$HAS_APEX" -eq 1 ]; then
            [ -d "/proc/${_pid}/root${APEX_CACERTS}" ] || return 1
        else
            [ -d "/proc/${_pid}/root${SYS_CACERTS}" ] || return 1
        fi
    fi
    _ns_id="$(readlink "$_ns_path" 2>/dev/null)" || return 1
    [ -n "$_ns_id" ] || return 1
    case " $SEEN_NS " in
        *" $_ns_id "*) return 1 ;;
    esac
    SEEN_NS="$SEEN_NS $_ns_id"
    inject_ns "$_pid" && NS_COUNT=$((NS_COUNT + 1))
    return 0
}

# How many namespaces phase 2 works on at the same time (v1.0.128; each one is a check and, only
# when something is missing, one nsenter + tmpfs mount in its own namespace).
NS_PARALLEL="${IHATEADS_CA_PARALLEL:-8}"
case "$NS_PARALLEL" in ''|*[!0-9]*|0) NS_PARALLEL=8 ;; esac

# One namespace of phase 2 (runs as a background job; reports a change through a marker file).
phase2_one() {
    _pid="$1"
    _zn=0
    case " $ZN_PIDS " in *" $_pid "*) _zn=1 ;; esac
    if [ "$_zn" -eq 1 ]; then
        [ -e "$ZN_SKIP_FLAG" ] && return 0
        if [ "$HAS_APEX" -eq 1 ]; then
            [ -d "/proc/${_pid}/root${APEX_CACERTS}" ] || return 0
        else
            [ -d "/proc/${_pid}/root${SYS_CACERTS}" ] || return 0
        fi
    fi
    CHANGED=0
    inject_ns "$_pid" || return 0
    [ "$CHANGED" -eq 1 ] && : > "$TMP_STAGE/changed.$_pid" 2>/dev/null
    return 0
}

# Phase 2: every remaining app namespace, each distinct mount namespace once (deduplicated by
# its inode in one stat call), NS_PARALLEL at a time. A namespace that already has everything is
# only checked (no nsenter, no copy). Keeps the run lock fresh and writes progress while it works.
inject_remaining_ns() {
    ZN_PIDS=" $(zn_zygote_pids | tr '\n' ' ') "
    _todo=""
    _total=0
    _list="$(unique_ns_pids)"
    while read -r _ino _pid; do
        [ -n "$_pid" ] || continue
        case " $SEEN_NS " in *" mnt:[$_ino] "*) continue ;; esac
        SEEN_NS="$SEEN_NS mnt:[$_ino]"
        _todo="$_todo $_pid"
        _total=$((_total + 1))
    done <<UNSEEN_EOF
$_list
UNSEEN_EOF
    _done=0
    _jobs=0
    set_progress 0 "$_total"
    for _pid in $_todo; do
        phase2_one "$_pid" &
        _jobs=$((_jobs + 1))
        _done=$((_done + 1))
        if [ "$_jobs" -ge "$NS_PARALLEL" ]; then
            wait
            _jobs=0
            touch "$LOCK_DIR" 2>/dev/null
            set_progress "$_done" "$_total"
            # Stop early when trust was turned off meanwhile (a --remove run waits on this lock).
            if [ $((_done % (NS_PARALLEL * 4))) -eq 0 ] && ! stage_still_wanted; then
                wait
                rm -f "$PROGRESS_FILE" 2>/dev/null
                log "Phase 2 stopped: the CA settings changed."
                return 0
            fi
        fi
    done
    wait
    rm -f "$PROGRESS_FILE" 2>/dev/null
    _nchg="$(ls "$TMP_STAGE" 2>/dev/null | grep -c '^changed\.')"
    NS_COUNT=$((NS_COUNT + _total))
    # Every namespace now lacks the dropped names; nothing to remember for them any more.
    rm -f "$DROPPED_LIST" 2>/dev/null
    log "Phase 2 completed (${NS_COUNT} total unique mount namespaces, ${_nchg:-0} updated)."
}

CHANGED="${CHANGED:-0}"

if [ "$PHASE2" -eq 1 ]; then
    inject_remaining_ns
    exit 0
fi

if command -v nsenter >/dev/null 2>&1; then
    # Phase 1 (synchronous, <2s): init + zygotes + system_server + running browsers
    # One pidof for every name (was: one per name, each scanning all of /proc).
    CRIT_PIDS="1 $(pidof zygote zygote64 webview_zygote usap32 usap64 zn-nsdaemon system_server $BROWSER_PKGS 2>/dev/null || true)"
    # Zygisk-Next zygotes are where apps get forked from, so they belong to phase 1 too.
    [ -e "$ZN_SKIP_FLAG" ] || CRIT_PIDS="$CRIT_PIDS $(zn_zygote_pids)"
    for pid in $CRIT_PIDS; do
        inject_pid_if_unseen "$pid" || true
    done
    log "Phase 1 injected ${COUNT} IHateAds CA cert(s) + ${XCOUNT:-0} custom/user CA(s) into ${NS_COUNT} critical namespace(s)."

    refresh_trust_and_browsers

    # Phase 2 detached after boot so service.sh never stalls; it inherits the lock and the
    # per-run stage and removes both when done.
    # IHATEADS_CA_SYNC=1 (the daemon's Apply / sync): phase 2 runs right here, so the caller
    # knows when every app has the new store and can show progress and a real result.
    if [ -z "${IHATEADS_CA_SYNC:-}" ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && command -v setsid >/dev/null 2>&1 && [ -f "$0" ]; then
        LOCK_HANDED=1
        touch "$LOCK_DIR" 2>/dev/null
        (
            for fd in 3 4 5 6 7 8 9; do eval "exec ${fd}>&-" 2>/dev/null || true; done
            setsid sh "$0" --phase2 "$TMP_STAGE" "$HAS_APEX" "$SEEN_NS" </dev/null >/dev/null 2>&1 &
            # phase 2 owns the lock from now on (it writes its own pid too)
            echo "$!" > "$LOCK_DIR.pid" 2>/dev/null
        )
        # The stage now belongs to phase 2: do not delete it on exit.
        trap 'true' EXIT
    else
        inject_remaining_ns
    fi
else
    inject_current_ns
    CHANGED=1
    log "Injected ${COUNT} IHateAds CA cert(s) + ${XCOUNT:-0} custom/user CA(s) into current mount namespace."
    refresh_trust_and_browsers
fi

log "Root CA trust setup completed successfully."
exit 0
