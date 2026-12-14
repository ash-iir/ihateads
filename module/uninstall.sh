#!/system/bin/sh
# IHateAds uninstall cleanup script

MODDIR="${0%/*}"
DATA_DIR="/data/adb/ihateads"
PID_FILE="${DATA_DIR}/ihateadsd.pid"

# 0. Back up user data (config + WireGuard profiles incl. private keys) so uninstalling
# never silently destroys credentials or customizations. service.sh restores config.json
# and wg*.conf from the newest backup on the first start after a reinstall.
# - umask 077: the archive holds private keys (was created 0666).
# - lists/ is not included: lists are re-downloaded (was 5-10 MB per backup).
# - only the 2 newest backups are kept.
if [ -d "$DATA_DIR" ] && command -v tar >/dev/null 2>&1; then
    BACKUP="/data/adb/ihateads-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
    # Only pass paths that exist: a missing wg*.conf glob used to make tar fail, which
    # silently skipped the whole backup before the data dir was deleted.
    ITEMS=""
    for item in "$DATA_DIR"/config.json "$DATA_DIR"/wg*.conf; do
        [ -e "$item" ] && ITEMS="$ITEMS ihateads/${item##*/}"
    done
    # shellcheck disable=SC2086
    if [ -n "$ITEMS" ] && (umask 077; cd /data/adb && tar -czf "ihateads-backup.tmp.tar.gz" $ITEMS 2>/dev/null && mv -f ihateads-backup.tmp.tar.gz "${BACKUP#/data/adb/}"); then
        echo "[ihateads-uninstall] Backup saved: $BACKUP"
    else
        rm -f "/data/adb/ihateads-backup.tmp.tar.gz" 2>/dev/null
        echo "[ihateads-uninstall] WARNING: could not create backup before deleting $DATA_DIR"
    fi
    # Tighten old backups and keep only the 2 newest
    chmod 0600 /data/adb/ihateads-backup-*.tar.gz 2>/dev/null
    n=0
    for old in $(ls -1t /data/adb/ihateads-backup-*.tar.gz 2>/dev/null); do
        n=$((n + 1))
        [ "$n" -gt 2 ] && rm -f "$old"
    done
fi

# 0. Stop the supervisor first so it does not respawn the daemon we are stopping
SUP="$(cat /dev/.ihateads_supervisor.pid 2>/dev/null)"
# (matches the old `service.sh --supervise` loop and scripts/supervise.sh)
if [ -n "$SUP" ] && tr '\0' ' ' < "/proc/$SUP/cmdline" 2>/dev/null | grep -q 'supervise'; then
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
        for chain in IHATEADS_DNS IHATEADS_HTTP IHATEADS_DOT IHATEADS_QUIC IHATEADS_FW IHATEADS_DNS6_BLK IHATEADS_WG_KS; do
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

_ca_cleanup_ns='
iha="$1"; stock="$2"; other="$3"
while grep -Eq " /data/misc/keychain/ct .* - tmpfs " /proc/self/mountinfo 2>/dev/null; do
    umount -l /data/misc/keychain/ct 2>/dev/null || break
done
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
        nsenter --mount="$_ns_path" -- sh -c "$_ca_cleanup_ns" sh "$_iha_certs" "$_apex_stock" "$_other_certs" 2>/dev/null || true
    done
else
    sh -c "$_ca_cleanup_ns" sh "$_iha_certs" "$_apex_stock" "$_other_certs" 2>/dev/null || true
fi
if command -v am >/dev/null 2>&1 && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    am broadcast -a android.security.action.TRUST_STORE_CHANGED >/dev/null 2>&1 || true
fi

# 4. Remove persistent data directory
rm -rf "$DATA_DIR"
