#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds user-data backup / restore (uninstall -> reinstall).
#
# Usage:
#   backup.sh backup    archive the user data of <data dir> to <backup dir>/ihateads-backup-<time>.tar.gz
#                       exit 0 only when the archive was written AND verified (uninstall.sh deletes
#                       the data dir only then); exit 1 otherwise (nothing deleted, data dir kept)
#   backup.sh restore   first start after a reinstall (no config.json yet): put the items of the
#                       newest backup back; never overwrites a file that already exists
#   backup.sh list      show the items in the newest backup (read-only)
#   backup.sh prune     delete backups older than 30 days and all but the newest one
#
# What is kept (all small; private keys inside, so the archive is 0600 under umask 077):
#   config.json (settings, custom rules, custom list URLs, allow/block lists, app choices),
#   wg*.conf (WireGuard profiles incl. private keys), userscripts/ (installed site scripts),
#   custom_cacerts/ (CA certificates the user added in Settings -> Certificates),
#   ca.pem + ca.key (the IHateAds Root CA, so a CA you trusted elsewhere keeps working),
#   disable_ca / skip_zygisk_ns / ui_lang (user switches).
# Not kept: lists/ (re-downloaded), stats, logs, tokens, pid files, update files.
# The private keys stay in the archive on purpose (without ca.key a reinstall would make a new CA
# and break every place the old one is trusted). To limit how long they sit on disk after an
# uninstall: only the newest backup is kept, and one older than 30 days is deleted, never
# restored (`prune`, run on every backup and restore, and by customize.sh on install).
#
# IHATEADS_DATA_DIR / IHATEADS_BACKUP_DIR override the paths (off-device tests and dry runs).

DATA_DIR="${IHATEADS_DATA_DIR:-/data/adb/ihateads}"
BACKUP_DIR="${IHATEADS_BACKUP_DIR:-${DATA_DIR%/*}}"
NAME="${DATA_DIR##*/}"
ITEMS_SPEC="config.json wg*.conf userscripts custom_cacerts ca.pem ca.key disable_ca skip_zygisk_ns ui_lang"

log() { echo "[ihateads-backup] $*"; }

KEEP_DAYS="${IHATEADS_BACKUP_KEEP_DAYS:-30}"
KEEP_COUNT=1

# Delete backups older than KEEP_DAYS days, then all but the KEEP_COUNT newest.
do_prune() {
    find "$BACKUP_DIR" -maxdepth 1 -name 'ihateads-backup-*.tar.gz' -mtime +"$KEEP_DAYS" 2>/dev/null \
        | while IFS= read -r old; do
            rm -f "$old" && log "expired backup removed: ${old##*/}"
        done
    n=0
    # shellcheck disable=SC2045
    for old in $(ls -1t "$BACKUP_DIR"/ihateads-backup-*.tar.gz 2>/dev/null); do
        n=$((n + 1))
        [ "$n" -gt "$KEEP_COUNT" ] && rm -f "$old"
    done
    return 0
}

newest_backup() {
    ls -1t "$BACKUP_DIR"/ihateads-backup-*.tar.gz 2>/dev/null | head -n 1
}

do_backup() {
    [ -d "$DATA_DIR" ] || { log "no data dir $DATA_DIR: nothing to back up"; return 0; }
    command -v tar >/dev/null 2>&1 || { log "ERROR: tar not found"; return 1; }
    mkdir -p "$BACKUP_DIR" 2>/dev/null
    items=""
    for spec in $ITEMS_SPEC; do
        for item in "$DATA_DIR"/$spec; do
            [ -e "$item" ] && items="$items $NAME/${item##*/}"
        done
    done
    if [ -z "$items" ]; then
        log "no user data in $DATA_DIR: nothing to back up"
        return 0
    fi
    stamp="$(date +%Y%m%d-%H%M%S 2>/dev/null || echo now)"
    out="$BACKUP_DIR/ihateads-backup-${stamp}.tar.gz"
    tmp="$BACKUP_DIR/.ihateads-backup.tmp.$$.tar.gz"
    rm -f "$tmp"
    # shellcheck disable=SC2086
    if ! (umask 077; cd "${DATA_DIR%/*}" && tar -czf "$tmp" $items 2>/dev/null); then
        rm -f "$tmp"
        log "ERROR: could not write the backup archive"
        return 1
    fi
    # Verify: every item must be listed in the archive before anyone may delete the data dir.
    listing="$(tar -tzf "$tmp" 2>/dev/null)"
    for it in $items; do
        if ! printf '%s\n' "$listing" | grep -Eq "^(\./)?${it}/?\$"; then
            rm -f "$tmp"
            log "ERROR: backup archive is incomplete (missing $it)"
            return 1
        fi
    done
    mv -f "$tmp" "$out" || { rm -f "$tmp"; log "ERROR: could not store the backup"; return 1; }
    chmod 0600 "$out" "$BACKUP_DIR"/ihateads-backup-*.tar.gz 2>/dev/null
    do_prune
    log "Backup saved: $out ($(echo $items | sed "s#$NAME/##g"))"
    return 0
}

do_restore() {
    # Only on the first start after a (re)install: an existing config means a live install.
    [ -f "$DATA_DIR/config.json" ] && return 0
    do_prune
    newest="$(newest_backup)"
    [ -n "$newest" ] && [ -f "$newest" ] || return 0
    command -v tar >/dev/null 2>&1 || return 0
    tmp="$BACKUP_DIR/.ihateads_restore.$$"
    rm -rf "$tmp"
    mkdir -p "$tmp" || return 0
    chmod 0700 "$tmp" 2>/dev/null
    if tar -xzf "$newest" -C "$tmp" 2>/dev/null && [ -d "$tmp/$NAME" ]; then
        mkdir -p "$DATA_DIR"
        # The CA only as a pair, and only when neither half exists yet.
        ca_ok=0
        [ -f "$tmp/$NAME/ca.pem" ] && [ -f "$tmp/$NAME/ca.key" ] && \
            [ ! -e "$DATA_DIR/ca.pem" ] && [ ! -e "$DATA_DIR/ca.key" ] && ca_ok=1
        (umask 077
         for src in "$tmp/$NAME"/*; do
             [ -e "$src" ] || continue
             base="${src##*/}"
             # Only known items, and never over something that already exists.
             ok=0
             for spec in $ITEMS_SPEC; do
                 # shellcheck disable=SC2254
                 case "$base" in $spec) ok=1 ;; esac
             done
             [ "$ok" -eq 1 ] || continue
             [ -e "$DATA_DIR/$base" ] && continue
             case "$base" in ca.pem|ca.key) [ "$ca_ok" -eq 1 ] || continue ;; esac
             cp -af "$src" "$DATA_DIR/" 2>/dev/null || continue
             echo "$base"
         done) > "$tmp/.restored"
        chown -R 0:0 "$DATA_DIR" 2>/dev/null
        chmod 0600 "$DATA_DIR"/wg*.conf "$DATA_DIR/ca.key" 2>/dev/null
        restored="$(cat "$tmp/.restored" 2>/dev/null | tr '\n' ' ')"
        log "restored from ${newest}: ${restored:-nothing}"
    fi
    rm -rf "$tmp"
    return 0
}

case "$1" in
    backup) do_backup ;;
    restore) do_restore ;;
    prune) do_prune ;;
    list)
        newest="$(newest_backup)"
        [ -n "$newest" ] || { echo "no backup in $BACKUP_DIR"; exit 0; }
        echo "$newest"
        tar -tzf "$newest" 2>/dev/null
        ;;
    *) echo "usage: $0 backup|restore|list" >&2; exit 2 ;;
esac
