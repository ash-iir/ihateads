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
# Per-run staging directory (finding 5): overlapping runs never share or wipe each other's
# stage. A run lock serializes runs, including the detached phase 2.
STAGE_BASE="/dev/.ihateads_cacerts_stage"
TMP_STAGE="${STAGE_BASE}.$$"
LOCK_DIR="/dev/.ihateads_ca.lock"
LOCK_HANDED=0

log() {
    echo "[ihateads-cacert] $(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'boot') $*"
}

release_lock() {
    [ "$LOCK_HANDED" -eq 1 ] && return 0
    rmdir "$LOCK_DIR" 2>/dev/null
}

acquire_lock() {
    _n=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        # A run that was killed leaves the lock behind; phase 2 touches it while it works,
        # so a lock untouched for 3 minutes is stale.
        if [ -n "$(find "$LOCK_DIR" -maxdepth 0 -mmin +3 2>/dev/null)" ]; then
            rmdir "$LOCK_DIR" 2>/dev/null
            continue
        fi
        _n=$((_n + 1))
        [ "$_n" -ge 90 ] && return 1
        sleep 0.5 2>/dev/null || sleep 1
    done
    return 0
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

PHASE2=0
if [ "$1" = "--phase2" ]; then
    # Detached phase 2 of an earlier run: it already owns the lock and its stage.
    PHASE2=1
    TMP_STAGE="$2"
    case "$TMP_STAGE" in "$STAGE_BASE".[0-9]*) ;; *) exit 1 ;; esac
    [ -d "$TMP_STAGE" ] || { rmdir "$LOCK_DIR" 2>/dev/null; exit 1; }
    HAS_APEX="$3"
    SEEN_NS="$4"
    trap 'rm -rf "$TMP_STAGE" 2>/dev/null; rmdir "$LOCK_DIR" 2>/dev/null' EXIT
    trap 'exit 1' INT TERM HUP
else
    if ! acquire_lock; then
        log "Another CA injection run is still working (lock busy 45s); skipping this run."
        exit 0
    fi
    trap 'rm -rf "$TMP_STAGE" 2>/dev/null; release_lock' EXIT
    trap 'exit 1' INT TERM HUP
    # Stages of runs that were killed before cleaning up
    for old_stage in "$STAGE_BASE" "$STAGE_BASE".*; do
        [ -e "$old_stage" ] && [ "$old_stage" != "$TMP_STAGE" ] && rm -rf "$old_stage"
    done
fi

if [ "$PHASE2" -eq 0 ]; then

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
count_dir() {
    ls -1 "$1" 2>/dev/null | wc -l | tr -d ' '
}

if [ "$PHASE2" -eq 0 ]; then
    mkdir -p "$TMP_STAGE/apex" "$TMP_STAGE/system"

    APEX_SOURCE=""
    for candidate in /apex/com.android.conscrypt@*/cacerts; do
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
    elif [ -d "$APEX_CACERTS" ]; then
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
    if [ -d "$LIVE_DIR" ]; then
        for f in "$LIVE_DIR"/*; do
            [ -f "$f" ] || continue
            [ -e "$STAGE_DIR/${f##*/}" ] || cp -f "$f" "$STAGE_DIR/" 2>/dev/null
        done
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
fi

STAGE_APEX_COUNT="$(count_dir "$TMP_STAGE/apex")"
STAGE_SYS_COUNT="$(count_dir "$TMP_STAGE/system")"

# A namespace is done when it has every IHateAds cert (same content) AND at least as many
# entries as the stage (finding 5: a partial store left by an interrupted run is repaired).
ns_has_all_certs() {
    target_pid="$1"
    target_dir="$2"
    min_count="$3"
    [ -d "$target_dir" ] || return 0
    for cert in "$DATA_CACERTS"/*.0; do
        [ -f "$cert" ] || continue
        name="$(basename "$cert")"
        cmp -s "$cert" "/proc/${target_pid}/root${target_dir}/${name}" 2>/dev/null || return 1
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

# Runs INSIDE the target mount namespace: $1 stage dir, $2 store dir, $3 SELinux ctx, $4 keep dir.
# Keeps every file the namespace trusts now, mounts a fresh tmpfs, puts back kept files, then
# the stage on top (union; never fewer entries than before).
NS_INJECT_SCRIPT='
stage="$1"; dir="$2"; ctx="$3"; keep="$4"
rm -rf "$keep"; mkdir -p "$keep" || exit 1
cp -af "$dir/." "$keep/" 2>/dev/null
while grep -q " $dir " /proc/self/mountinfo 2>/dev/null; do
    umount -l "$dir" 2>/dev/null || break
done
if ! mount -t tmpfs -o mode=0755,uid=0,gid=0 tmpfs "$dir" 2>/dev/null; then
    rm -rf "$keep"; exit 1
fi
cp -af "$keep/." "$dir/" 2>/dev/null
if ! cp -af "$stage/." "$dir/" 2>/dev/null; then
    rm -rf "$keep"; exit 1
fi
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
        "$TMP_STAGE/$stage_sub" "$store" "$SELINUX_CTX" "/dev/.ihateads_ca_keep.$$.$target_pid" 2>/dev/null
}

# Inject the union store into a specific mount namespace (by PID)
inject_ns() {
    target_pid="$1"
    [ -r "/proc/$target_pid/ns/mnt" ] || return 1

    if [ "$HAS_APEX" -eq 1 ] && ! ns_has_all_certs "$target_pid" "$APEX_CACERTS" "$STAGE_APEX_COUNT"; then
        ns_inject_store "$target_pid" "$APEX_CACERTS" apex && CHANGED=1
    fi

    if [ "$HAS_APEX" -eq 1 ]; then
        if [ -d "$SYS_CACERTS" ] && ns_has_any_cert_file "$target_pid" "$SYS_CACERTS"; then
            while nsenter --mount="/proc/$target_pid/ns/mnt" -- grep -q " $SYS_CACERTS " /proc/self/mountinfo 2>/dev/null; do
                nsenter --mount="/proc/$target_pid/ns/mnt" -- umount -l "$SYS_CACERTS" 2>/dev/null || break
            done
        fi
    elif [ -d "$SYS_CACERTS" ] && ! ns_has_all_certs "$target_pid" "$SYS_CACERTS" "$STAGE_SYS_COUNT"; then
        ns_inject_store "$target_pid" "$SYS_CACERTS" system && CHANGED=1
    fi
    return 0
}

# Fallback direct mount in current namespace when nsenter is unavailable (e.g. early post-fs-data)
inject_current_ns() {
    if [ "$HAS_APEX" -eq 0 ] && [ -d "$SYS_CACERTS" ]; then
        sh -c "$NS_INJECT_SCRIPT" sh "$TMP_STAGE/system" "$SYS_CACERTS" "$SELINUX_CTX" "/dev/.ihateads_ca_keep.$$" 2>/dev/null
    fi
    if [ "$HAS_APEX" -eq 1 ] && [ -d "$APEX_CACERTS" ]; then
        sh -c "$NS_INJECT_SCRIPT" sh "$TMP_STAGE/apex" "$APEX_CACERTS" "$SELINUX_CTX" "/dev/.ihateads_ca_keep.$$" 2>/dev/null
    fi
}

BROWSER_PKGS="com.android.chrome com.chrome.beta com.chrome.dev com.chrome.canary com.brave.browser com.brave.browser_beta com.duckduckgo.mobile.android mark.via.gp net.quetta.browser com.heytap.browser com.sec.android.app.sbrowser com.microsoft.emmx com.opera.browser com.opera.mini.native com.vivaldi.browser com.kiwibrowser.browser com.yandex.browser com.UCMobile.intl com.mi.globalbrowser com.android.browser"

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
    case "$_comm" in
        *zygote_next*|*_zygote_native*) return 1 ;;
    esac
    _ns_id="$(readlink "$_ns_path" 2>/dev/null)" || return 1
    [ -n "$_ns_id" ] || return 1
    case " $SEEN_NS " in
        *" $_ns_id "*) return 1 ;;
    esac
    SEEN_NS="$SEEN_NS $_ns_id"
    inject_ns "$_pid" && NS_COUNT=$((NS_COUNT + 1))
    return 0
}

# Phase 2: every remaining app namespace. Keeps the run lock fresh while it works.
inject_remaining_ns() {
    for ns_path in /proc/[0-9]*/ns/mnt; do
        [ -r "$ns_path" ] || continue
        pid="${ns_path#/proc/}"
        pid="${pid%/ns/mnt}"
        touch "$LOCK_DIR" 2>/dev/null
        inject_pid_if_unseen "$pid" || true
    done
    log "Phase 2 completed (${NS_COUNT} total unique mount namespaces)."
}

CHANGED="${CHANGED:-0}"

if [ "$PHASE2" -eq 1 ]; then
    inject_remaining_ns
    exit 0
fi

if command -v nsenter >/dev/null 2>&1; then
    # Phase 1 (synchronous, <2s): init + zygotes + system_server + running browsers
    CRIT_PIDS="1"
    for proc_name in zygote zygote64 webview_zygote usap32 usap64 zn-nsdaemon system_server $BROWSER_PKGS; do
        for p in $(pidof "$proc_name" 2>/dev/null || true); do
            CRIT_PIDS="$CRIT_PIDS $p"
        done
    done
    for pid in $CRIT_PIDS; do
        inject_pid_if_unseen "$pid" || true
    done
    log "Phase 1 injected ${COUNT} IHateAds CA cert(s) into ${NS_COUNT} critical namespace(s)."

    refresh_trust_and_browsers

    # Phase 2 detached after boot so service.sh never stalls; it inherits the lock and the
    # per-run stage and removes both when done.
    if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && command -v setsid >/dev/null 2>&1 && [ -f "$0" ]; then
        LOCK_HANDED=1
        touch "$LOCK_DIR" 2>/dev/null
        (
            for fd in 3 4 5 6 7 8 9; do eval "exec ${fd}>&-" 2>/dev/null || true; done
            setsid sh "$0" --phase2 "$TMP_STAGE" "$HAS_APEX" "$SEEN_NS" </dev/null >/dev/null 2>&1 &
        )
        # The stage now belongs to phase 2: do not delete it on exit.
        trap 'true' EXIT
    else
        inject_remaining_ns
    fi
else
    inject_current_ns
    CHANGED=1
    log "Injected ${COUNT} IHateAds CA cert(s) into current mount namespace."
    refresh_trust_and_browsers
fi

log "Root CA trust setup completed successfully."
exit 0
