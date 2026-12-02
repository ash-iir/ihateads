#!/system/bin/sh
# IHateAds Root CA system trust installer (post-fs-data + live zero-reboot propagation)
# Supports Android 10-13 (/system/etc/security/cacerts) and Android 14-17+ Conscrypt APEX
# (/apex/com.android.conscrypt/cacerts) via clean per-namespace tmpfs injection + SELinux context,
# plus /data/misc/user/0/cacerts-added/ sync for Chrome/Conscrypt.

DATA_CACERTS="/data/adb/ihateads/cacerts"
SYS_CACERTS="/system/etc/security/cacerts"
APEX_CACERTS="/apex/com.android.conscrypt/cacerts"
USER_CACERTS="/data/misc/user/0/cacerts-added"
SELINUX_CTX="u:object_r:system_file:s0"
TMP_STAGE="/dev/.ihateads_cacerts_stage"

log() {
    echo "[ihateads-cacert] $(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'boot') $*"
}

# Check whether any custom *.0 Root CA certificate exists
has_custom_certs() {
    for f in "$DATA_CACERTS"/*.0; do
        [ -f "$f" ] && return 0
    done
    return 1
}

if ! has_custom_certs; then
    log "No custom Root CA (*.0) found in ${DATA_CACERTS}; skipping mount."
    exit 0
fi

# 0. Disable Android 16/17 Conscrypt default Certificate Transparency (CT) enforcement
# so locally-signed MITM leaf certs (0 SCTs) are not rejected with NOT_ENOUGH_SCTS.
if command -v device_config >/dev/null 2>&1; then
    device_config put network_security com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled false 2>/dev/null || true
    device_config put network_security CertificateTransparencyLogList__service_enabled false 2>/dev/null || true
fi

# Mount a clean, read-only, non-destructive tmpfs overlay over /data/misc/keychain/ct so
# system_server cannot recreate v3/log_list.ctfb and Conscrypt skips CT on MITM leaf certs.
CT_DIR="/data/misc/keychain/ct"
if [ -d "$CT_DIR" ]; then
    if command -v nsenter >/dev/null 2>&1 && [ -r /proc/1/ns/mnt ]; then
        if ! nsenter --mount=/proc/1/ns/mnt -- grep -Eq " $CT_DIR ro,.* - tmpfs " /proc/self/mountinfo 2>/dev/null; then
            while nsenter --mount=/proc/1/ns/mnt -- grep -q " $CT_DIR " /proc/self/mountinfo 2>/dev/null; do
                nsenter --mount=/proc/1/ns/mnt -- umount -l "$CT_DIR" 2>/dev/null || break
            done
            nsenter --mount=/proc/1/ns/mnt -- mount -t tmpfs -o mode=0555,uid=0,gid=0 tmpfs "$CT_DIR" 2>/dev/null || true
            nsenter --mount=/proc/1/ns/mnt -- chcon u:object_r:keychain_data_file:s0 "$CT_DIR" 2>/dev/null || true
            nsenter --mount=/proc/1/ns/mnt -- mount -o remount,ro,mode=0555,uid=0,gid=0 "$CT_DIR" 2>/dev/null || true
        fi
    elif ! grep -Eq " $CT_DIR ro,.* - tmpfs " /proc/self/mountinfo 2>/dev/null; then
        while grep -q " $CT_DIR " /proc/self/mountinfo 2>/dev/null; do
            umount -l "$CT_DIR" 2>/dev/null || break
        done
        mount -t tmpfs -o mode=0555,uid=0,gid=0 tmpfs "$CT_DIR" 2>/dev/null || true
        chcon u:object_r:keychain_data_file:s0 "$CT_DIR" 2>/dev/null || true
        mount -o remount,ro,mode=0555,uid=0,gid=0 "$CT_DIR" 2>/dev/null || true
    fi
fi

# 1. Sync custom CA(s) into /data/misc/user/0/cacerts-added/ (user cert store for Chrome/Conscrypt)
if [ -d "/data/misc/user/0" ]; then
    mkdir -p "$USER_CACERTS"
    chown 1000:1000 "$USER_CACERTS" 2>/dev/null || true
    chmod 0755 "$USER_CACERTS" 2>/dev/null || true
    for cert in "$DATA_CACERTS"/*.0; do
        [ -f "$cert" ] || continue
        name="$(basename "$cert")"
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

# 2. Stage merged system + Conscrypt APEX certificates + IHateAds CA(s)
rm -rf "$TMP_STAGE"
mkdir -p "$TMP_STAGE/apex" "$TMP_STAGE/system"

# Locate untouched versioned Conscrypt APEX source if present
APEX_SOURCE=""
for candidate in /apex/com.android.conscrypt@*/cacerts; do
    [ -d "$candidate" ] || continue
    cnt="$(ls -1 "$candidate" 2>/dev/null | wc -l | tr -d ' ')"
    if [ "${cnt:-0}" -ge 50 ] 2>/dev/null; then
        APEX_SOURCE="$candidate"
        break
    fi
done

HAS_APEX=0
if [ -n "$APEX_SOURCE" ] && [ -d "$APEX_SOURCE" ]; then
    cp -a "$APEX_SOURCE"/. "$TMP_STAGE/apex/" 2>/dev/null || cp -f "$APEX_SOURCE"/* "$TMP_STAGE/apex/" 2>/dev/null
    HAS_APEX=1
elif [ -d "$APEX_CACERTS" ]; then
    apex_cnt="$(ls -1 "$APEX_CACERTS" 2>/dev/null | wc -l | tr -d ' ')"
    if [ "${apex_cnt:-0}" -ge 50 ] 2>/dev/null; then
        cp -a "$APEX_CACERTS"/. "$TMP_STAGE/apex/" 2>/dev/null || cp -f "$APEX_CACERTS"/* "$TMP_STAGE/apex/" 2>/dev/null
        HAS_APEX=1
    fi
fi

if [ "$HAS_APEX" -eq 0 ] && [ -d "$SYS_CACERTS" ]; then
    cp -a "$SYS_CACERTS"/. "$TMP_STAGE/system/" 2>/dev/null || cp -f "$SYS_CACERTS"/* "$TMP_STAGE/system/" 2>/dev/null
fi

COUNT=0
for cert in "$DATA_CACERTS"/*.0; do
    [ -f "$cert" ] || continue
    name="$(basename "$cert")"
    [ "$HAS_APEX" -eq 1 ] && cp -f "$cert" "$TMP_STAGE/apex/$name"
    [ "$HAS_APEX" -eq 0 ] && [ -d "$SYS_CACERTS" ] && cp -f "$cert" "$TMP_STAGE/system/$name"
    COUNT=$((COUNT + 1))
done

chown -R 0:0 "$TMP_STAGE" 2>/dev/null || true
chmod 0755 "$TMP_STAGE" "$TMP_STAGE/apex" "$TMP_STAGE/system" 2>/dev/null || true
chmod 0644 "$TMP_STAGE/apex"/* "$TMP_STAGE/system"/* 2>/dev/null || true
if command -v chcon >/dev/null 2>&1; then
    chcon -R "$SELINUX_CTX" "$TMP_STAGE" 2>/dev/null || true
fi

# Fast-check in-process via /proc/$pid/root whether all custom *.0 certs are already present
ns_has_all_certs() {
    target_pid="$1"
    target_dir="$2"
    [ -d "$target_dir" ] || return 0
    for cert in "$DATA_CACERTS"/*.0; do
        [ -f "$cert" ] || continue
        name="$(basename "$cert")"
        [ -f "/proc/${target_pid}/root${target_dir}/${name}" ] || return 1
    done
    return 0
}

# Inject clean tmpfs overlay into a specific mount namespace (by PID)
inject_ns() {
    target_pid="$1"
    [ -r "/proc/$target_pid/ns/mnt" ] || return 1

    if [ "$HAS_APEX" -eq 1 ] && ! ns_has_all_certs "$target_pid" "$APEX_CACERTS"; then
        while nsenter --mount="/proc/$target_pid/ns/mnt" -- grep -q " $APEX_CACERTS " /proc/self/mountinfo 2>/dev/null; do
            nsenter --mount="/proc/$target_pid/ns/mnt" -- umount -l "$APEX_CACERTS" 2>/dev/null || break
        done
        if nsenter --mount="/proc/$target_pid/ns/mnt" -- mount -t tmpfs -o mode=0755,uid=0,gid=0 tmpfs "$APEX_CACERTS" 2>/dev/null; then
            if ! nsenter --mount="/proc/$target_pid/ns/mnt" -- sh -c "cp -af '$TMP_STAGE/apex/.' '$APEX_CACERTS/' && chown -R 0:0 '$APEX_CACERTS' 2>/dev/null; chmod 0755 '$APEX_CACERTS'; chmod 0644 '$APEX_CACERTS'/* 2>/dev/null; chcon -R '$SELINUX_CTX' '$APEX_CACERTS' 2>/dev/null || true" 2>/dev/null; then
                nsenter --mount="/proc/$target_pid/ns/mnt" -- umount -l "$APEX_CACERTS" 2>/dev/null || true
            fi
        fi
    fi

    if [ "$HAS_APEX" -eq 1 ]; then
        if [ -d "$SYS_CACERTS" ] && ns_has_all_certs "$target_pid" "$SYS_CACERTS"; then
            while nsenter --mount="/proc/$target_pid/ns/mnt" -- grep -q " $SYS_CACERTS " /proc/self/mountinfo 2>/dev/null; do
                nsenter --mount="/proc/$target_pid/ns/mnt" -- umount -l "$SYS_CACERTS" 2>/dev/null || break
            done
        fi
    elif [ -d "$SYS_CACERTS" ] && ! ns_has_all_certs "$target_pid" "$SYS_CACERTS"; then
        while nsenter --mount="/proc/$target_pid/ns/mnt" -- grep -q " $SYS_CACERTS " /proc/self/mountinfo 2>/dev/null; do
            nsenter --mount="/proc/$target_pid/ns/mnt" -- umount -l "$SYS_CACERTS" 2>/dev/null || break
        done
        if nsenter --mount="/proc/$target_pid/ns/mnt" -- mount -t tmpfs -o mode=0755,uid=0,gid=0 tmpfs "$SYS_CACERTS" 2>/dev/null; then
            if ! nsenter --mount="/proc/$target_pid/ns/mnt" -- sh -c "cp -af '$TMP_STAGE/system/.' '$SYS_CACERTS/' && chown -R 0:0 '$SYS_CACERTS' 2>/dev/null; chmod 0755 '$SYS_CACERTS'; chmod 0644 '$SYS_CACERTS'/* 2>/dev/null; chcon -R '$SELINUX_CTX' '$SYS_CACERTS' 2>/dev/null || true" 2>/dev/null; then
                nsenter --mount="/proc/$target_pid/ns/mnt" -- umount -l "$SYS_CACERTS" 2>/dev/null || true
            fi
        fi
    fi
}

# Fallback direct mount in current namespace when nsenter is unavailable (e.g. early post-fs-data)
inject_current_ns() {
    if [ "$HAS_APEX" -eq 0 ] && [ -d "$SYS_CACERTS" ]; then
        if mount -t tmpfs -o mode=0755,uid=0,gid=0 tmpfs "$SYS_CACERTS" 2>/dev/null; then
            if cp -af "$TMP_STAGE/system/." "$SYS_CACERTS/" 2>/dev/null || cp -f "$TMP_STAGE/system/"* "$SYS_CACERTS/" 2>/dev/null; then
                chown -R 0:0 "$SYS_CACERTS" 2>/dev/null || true
                chmod 0755 "$SYS_CACERTS"
                chmod 0644 "$SYS_CACERTS"/* 2>/dev/null || true
                chcon -R "$SELINUX_CTX" "$SYS_CACERTS" 2>/dev/null || true
            else
                umount -l "$SYS_CACERTS" 2>/dev/null || true
            fi
        fi
    fi
    if [ "$HAS_APEX" -eq 1 ] && [ -d "$APEX_CACERTS" ]; then
        if mount -t tmpfs -o mode=0755,uid=0,gid=0 tmpfs "$APEX_CACERTS" 2>/dev/null; then
            if cp -af "$TMP_STAGE/apex/." "$APEX_CACERTS/" 2>/dev/null || cp -f "$TMP_STAGE/apex/"* "$APEX_CACERTS/" 2>/dev/null; then
                chown -R 0:0 "$APEX_CACERTS" 2>/dev/null || true
                chmod 0755 "$APEX_CACERTS"
                chmod 0644 "$APEX_CACERTS"/* 2>/dev/null || true
                chcon -R "$SELINUX_CTX" "$APEX_CACERTS" 2>/dev/null || true
            else
                umount -l "$APEX_CACERTS" 2>/dev/null || true
            fi
        fi
    fi
}

if command -v nsenter >/dev/null 2>&1; then
    # Scan /proc/*/ns/mnt directly (100% portable across Toybox/BusyBox/procps) to cover
    # PID 1 (init), zygote/zygote64, system_server, and EVERY running app (Chrome, browsers, etc.),
    # deduplicated by unique mount namespace ID.
    SEEN_NS=""
    NS_COUNT=0
    for ns_path in /proc/1/ns/mnt /proc/[0-9]*/ns/mnt; do
        [ -r "$ns_path" ] || continue
        pid="${ns_path#/proc/}"
        pid="${pid%/ns/mnt}"
        comm="$(cat "/proc/$pid/comm" 2>/dev/null || true)"
        case "$comm" in
            *zygote_next*|*_zygote_native*) continue ;;
        esac
        ns_id="$(readlink "$ns_path" 2>/dev/null)" || continue
        [ -n "$ns_id" ] || continue
        case " $SEEN_NS " in
            *" $ns_id "*) continue ;;
        esac
        SEEN_NS="$SEEN_NS $ns_id"
        inject_ns "$pid" && NS_COUNT=$((NS_COUNT + 1))
    done
    log "Injected ${COUNT} IHateAds CA cert(s) into ${NS_COUNT} unique mount namespace(s) (init + zygote + running apps)."
else
    inject_current_ns
    log "Injected ${COUNT} IHateAds CA cert(s) into current mount namespace."
fi

rm -rf "$TMP_STAGE"
log "Root CA trust setup completed successfully."
exit 0
