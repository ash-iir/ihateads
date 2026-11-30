#!/system/bin/sh
# IHateAds post-fs-data stage: mount Root CA into system trust store before zygote starts

MODDIR="${0%/*}"

mkdir -p /data/adb/ihateads/cacerts

if [ -f "$MODDIR/scripts/cacert.sh" ]; then
    sh "$MODDIR/scripts/cacert.sh" >/dev/null 2>&1
fi
