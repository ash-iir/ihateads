#!/system/bin/sh
# IHateAds post-fs-data stage: mount Root CA into system trust store before zygote starts

MODDIR="${0%/*}"
LOG_FILE="/data/adb/ihateads/cacert.log"

mkdir -p /data/adb/ihateads/cacerts

if [ -f "$MODDIR/scripts/cacert.sh" ]; then
    sh "$MODDIR/scripts/cacert.sh" >> "$LOG_FILE" 2>&1
fi
