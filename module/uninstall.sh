#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds uninstall cleanup script

MODDIR="${0%/*}"
DATA_DIR="/data/adb/ihateads"
PID_FILE="${DATA_DIR}/ihateadsd.pid"

# 0. Back up user data (settings, custom rules / list URLs, WireGuard profiles incl. private
# keys, installed site scripts, the Root CA and user switches) so uninstalling never silently
# destroys credentials or customizations. scripts/backup.sh writes a verified, 0600 archive
# /data/adb/ihateads-backup-<time>.tar.gz (2 newest kept); service.sh restores it on the first
# start after a reinstall. The data dir is deleted at the end ONLY when that backup succeeded.
BACKUP_OK=0

# True if /proc/<pid>/cmdline contains <text>. Uses `cat` in a command substitution
# (NUL bytes are dropped, so "sh\0/x/supervise.sh" reads "sh/x/supervise.sh").
# Never `tr '\0' ' ' < /proc/<pid>/cmdline`: if <pid> exits after the redirect opened
# the file, every read() returns ESRCH and toybox tr (Android's /system/bin/tr) loops
# on read() == -1 forever at 100% CPU (seen on CPH2653: 10 h CPU under iptables.sh sync).
pid_cmdline_has() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    _pch_c="$(cat "/proc/$1/cmdline" 2>/dev/null)"
    case "$_pch_c" in *"$2"*) return 0 ;; esac
    return 1
}

if [ -f "$MODDIR/scripts/backup.sh" ]; then
    sh "$MODDIR/scripts/backup.sh" backup && BACKUP_OK=1
fi

# 0. Stop the supervisor first so it does not respawn the daemon we are stopping
SUP="$(cat /dev/.ihateads_supervisor.pid 2>/dev/null)"
# (matches the old `service.sh --supervise` loop and scripts/supervise.sh)
if [ -n "$SUP" ] && pid_cmdline_has "$SUP" supervise; then
    kill "$SUP" 2>/dev/null || true
fi
rm -f /dev/.ihateads_supervisor.pid /dev/.ihateads_start_failed /dev/.ihateads_deactivated \
    /dev/.ihateads_ipt.state /dev/.ihateads_pdns.cache 2>/dev/null

# 1. Stop ihateadsd daemon cleanly
if [ -f "$PID_FILE" ]; then
    PID="$(cat "$PID_FILE" 2>/dev/null)"
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
        kill "$PID" 2>/dev/null || true
        sleep 1
        kill -9 "$PID" 2>/dev/null || true
    fi
fi
pkill -x ihateadsd 2>/dev/null || killall ihateadsd 2>/dev/null || true

# 2. Stop WireGuard tunnel & flush all IHateAds iptables/ip6tables rules
if [ -f "$MODDIR/scripts/wireguard.sh" ]; then
    sh "$MODDIR/scripts/wireguard.sh" stop 2>/dev/null || true
fi
if [ -f "$MODDIR/scripts/iptables.sh" ]; then
    sh "$MODDIR/scripts/iptables.sh" stop 2>/dev/null || true
fi

# Fallback inline teardown in case scripts/ were already removed
for cmd in iptables ip6tables; do
    command -v "$cmd" >/dev/null 2>&1 || continue
    for table in nat filter; do
        for chain in IHATEADS_DNS IHATEADS_HTTP IHATEADS_SNI IHATEADS_DOT IHATEADS_QUIC IHATEADS_FW IHATEADS_DNS6_BLK IHATEADS_WG_KS; do
            while "$cmd" -w 5 -t "$table" -D OUTPUT -j "$chain" 2>/dev/null; do :; done
            "$cmd" -w 5 -t "$table" -F "$chain" 2>/dev/null || true
            "$cmd" -w 5 -t "$table" -X "$chain" 2>/dev/null || true
        done
    done
    while "$cmd" -w 5 -t mangle -D OUTPUT -j IHATEADS_WG 2>/dev/null; do :; done
    "$cmd" -w 5 -t mangle -F IHATEADS_WG 2>/dev/null || true
    "$cmd" -w 5 -t mangle -X IHATEADS_WG 2>/dev/null || true
    while "$cmd" -w 5 -t mangle -D POSTROUTING -j IHATEADS_WG_MSS 2>/dev/null; do :; done
    "$cmd" -w 5 -t mangle -F IHATEADS_WG_MSS 2>/dev/null || true
    "$cmd" -w 5 -t mangle -X IHATEADS_WG_MSS 2>/dev/null || true
    while "$cmd" -w 5 -t nat -D POSTROUTING -j IHATEADS_WG_NAT 2>/dev/null; do :; done
    "$cmd" -w 5 -t nat -F IHATEADS_WG_NAT 2>/dev/null || true
    "$cmd" -w 5 -t nat -X IHATEADS_WG_NAT 2>/dev/null || true
    while "$cmd" -w 5 -t filter -D OUTPUT -j IHATEADS_WG6_BLK 2>/dev/null; do :; done
    "$cmd" -w 5 -t filter -F IHATEADS_WG6_BLK 2>/dev/null || true
    "$cmd" -w 5 -t filter -X IHATEADS_WG6_BLK 2>/dev/null || true
done
if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -w 5 -t mangle -D OUTPUT -j IHATEADS_DNS6M 2>/dev/null; do :; done
    ip6tables -w 5 -t mangle -F IHATEADS_DNS6M 2>/dev/null || true
    ip6tables -w 5 -t mangle -X IHATEADS_DNS6M 2>/dev/null || true
    while ip6tables -w 5 -t mangle -D PREROUTING -j IHATEADS_DNS6T 2>/dev/null; do :; done
    ip6tables -w 5 -t mangle -F IHATEADS_DNS6T 2>/dev/null || true
    ip6tables -w 5 -t mangle -X IHATEADS_DNS6T 2>/dev/null || true
fi
if command -v ip >/dev/null 2>&1; then
    for p in 9995 9996 9997 9998; do
        while ip rule del pref "$p" 2>/dev/null; do :; done
        while ip -6 rule del pref "$p" 2>/dev/null; do :; done
    done
    ip route flush table 198 2>/dev/null || true
    ip -6 route flush table 198 2>/dev/null || true
    ip link del dev wg_ihateads 2>/dev/null || true
    while ip -6 rule del pref 9999 2>/dev/null; do :; done
    ip -6 route flush table 197 2>/dev/null || true
    ip -6 route del local ::/0 dev lo table 97 2>/dev/null || true
fi

# 3. Remove synced IHateAds CA cert(s) from Android user cert store
if [ -d "${DATA_DIR}/cacerts" ] && [ -d "/data/misc/user/0/cacerts-added" ]; then
    for cert in "${DATA_DIR}/cacerts"/*.0; do
        [ -f "$cert" ] || continue
        rm -f "/data/misc/user/0/cacerts-added/$(basename "$cert")"
    done
fi

# 3b. Restore default Android Conscrypt Certificate Transparency settings & unmount tmpfs overlays
if command -v device_config >/dev/null 2>&1; then
    device_config delete network_security com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled 2>/dev/null || true
    device_config delete network_security CertificateTransparencyLogList__service_enabled 2>/dev/null || true
fi
_iha_certs="5047564e.0"
if [ -d "${DATA_DIR}/cacerts" ]; then
    for _c in "${DATA_DIR}/cacerts"/*.0; do
        [ -f "$_c" ] || continue
        _cn="${_c##*/}"
        case " $_iha_certs " in *" $_cn "*) ;; *) _iha_certs="$_iha_certs $_cn" ;; esac
    done
fi
# v1.0.127: custom / user CAs IHateAds put into the system store (never the user stores).
for _l in "${DATA_DIR}/cacerts_injected.list" "${DATA_DIR}/cacerts_dropped.list"; do
    [ -f "$_l" ] || continue
    while IFS= read -r _cn || [ -n "$_cn" ]; do
        case "$_cn" in [0-9a-f]*.[0-9]*) ;; *) continue ;; esac
        case " $_iha_certs " in *" $_cn "*) ;; *) _iha_certs="$_iha_certs $_cn" ;; esac
    done < "$_l"
done
_apex_stock=""
for _cand in /apex/com.android.conscrypt@*/cacerts; do
    [ -d "$_cand" ] || continue
    _cnt="$(ls -1 "$_cand" 2>/dev/null | wc -l | tr -d ' ')"
    if [ "${_cnt:-0}" -ge 50 ] 2>/dev/null; then
        _apex_stock="$_cand"
        break
    fi
done
_other_certs=""
for _mc in /data/adb/modules/*/system/etc/security/cacerts/*.[0-9]*; do
    [ -f "$_mc" ] || continue
    case "$_mc" in */modules/ihateads/*) continue ;; esac
    _mn="${_mc##*/}"
    case " $_other_certs " in *" $_mn "*) ;; *) _other_certs="$_other_certs $_mn" ;; esac
done

# CT dir: only IHateAds's own overlay comes off (same rule as cacert.sh --remove).
_ct_fn="$(cat <<'CTFN_EOF'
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
_ca_cleanup_ns='
iha="$1"; stock="$2"; other="$3"
ct_unmount_ours || true
for mp in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
    grep -Eq " $mp .* - tmpfs " /proc/self/mountinfo 2>/dev/null || continue
    for c in $iha; do
        rm -f "$mp/$c" 2>/dev/null || true
    done
    keep_tmpfs=0
    for c in $other; do
        if [ -f "$mp/$c" ]; then
            keep_tmpfs=1
            break
        fi
    done
    if [ "$keep_tmpfs" -eq 0 ] && [ "$mp" = "/apex/com.android.conscrypt/cacerts" ] && [ -n "$stock" ] && [ -d "$stock" ]; then
        for f in "$mp"/*.[0-9]*; do
            [ -f "$f" ] || continue
            if [ ! -e "$stock/${f##*/}" ]; then
                keep_tmpfs=1
                break
            fi
        done
    fi
    if [ "$keep_tmpfs" -eq 0 ]; then
        while grep -Eq " $mp .* - tmpfs " /proc/self/mountinfo 2>/dev/null; do
            umount -l "$mp" 2>/dev/null || break
        done
    fi
done
'

_seen_ns=""
if command -v nsenter >/dev/null 2>&1; then
    for _ns_path in /proc/1/ns/mnt /proc/[0-9]*/ns/mnt; do
        [ -r "$_ns_path" ] || continue
        _pid="${_ns_path#/proc/}"; _pid="${_pid%/ns/mnt}"
        grep -Eq ' (/data/misc/keychain/ct|/system/etc/security/cacerts|/apex/com\.android\.conscrypt/cacerts) .* - tmpfs ' "/proc/${_pid}/mountinfo" 2>/dev/null || continue
        _ns_id="$(readlink "$_ns_path" 2>/dev/null)" || continue
        case " $_seen_ns " in *" $_ns_id "*) continue ;; esac
        _seen_ns="$_seen_ns $_ns_id"
        nsenter --mount="$_ns_path" -- sh -c "$_ct_fn
$_ca_cleanup_ns" sh "$_iha_certs" "$_apex_stock" "$_other_certs" 2>/dev/null || true
    done
else
    sh -c "$_ct_fn
$_ca_cleanup_ns" sh "$_iha_certs" "$_apex_stock" "$_other_certs" 2>/dev/null || true
fi
if command -v am >/dev/null 2>&1 && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    am broadcast -a android.security.action.TRUST_STORE_CHANGED >/dev/null 2>&1 || true
fi

# 4. Remove the persistent data directory - only when the backup above was verified.
# Without a backup, only re-downloadable / runtime files go and the user data stays in place
# (a reinstall simply picks it up again).
if [ "$BACKUP_OK" -eq 1 ]; then
    rm -rf "$DATA_DIR"
else
    echo "[ihateads-uninstall] WARNING: no verified backup; keeping user data in $DATA_DIR (removed lists/runtime files only)"
    rm -rf "$DATA_DIR/lists" "$DATA_DIR/cacerts" 2>/dev/null
    rm -f "$DATA_DIR"/ihateadsd.pid "$DATA_DIR"/ihateadsd.boot "$DATA_DIR"/update.zip "$DATA_DIR"/update.status \
        "$DATA_DIR"/webui_token "$DATA_DIR"/stats.json "$DATA_DIR"/.wg_endpoint_ip 2>/dev/null
fi
