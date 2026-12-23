#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds post-fs-data stage: mount Root CA into system trust store before zygote starts

MODDIR="${0%/*}"

mkdir -p /data/adb/ihateads/cacerts

# cacert.sh skips all CA injection, tmpfs mounts and CT changes when "system_ca_trust" is
# false in config.json or /data/adb/ihateads/disable_ca exists (issue #17).
if [ -f "$MODDIR/scripts/cacert.sh" ]; then
    sh "$MODDIR/scripts/cacert.sh" >/dev/null 2>&1
fi
