#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds: remember the device language for the WebUI (i18n).
# Called by customize.sh at install/update time:  sh ui_lang.sh /data/adb/ihateads
#
# Writes <data_dir>/ui_lang_device with the device locale (e.g. "zh-CN", "pt-BR", "en-US"),
# read by module/webroot/i18n.js as the default UI language on first start.
# A language the user picked in WebUI Settings lives in <data_dir>/ui_lang; when that file
# exists this script does nothing, so a user's choice is never overwritten on update.
# Always exits 0: a missing locale must never fail the install.

DATA_DIR="${1:-/data/adb/ihateads}"
[ -d "$DATA_DIR" ] || exit 0
[ -s "$DATA_DIR/ui_lang" ] && exit 0

loc="$(getprop persist.sys.locale 2>/dev/null)"
[ -n "$loc" ] || loc="$(getprop ro.product.locale 2>/dev/null)"
if [ -z "$loc" ]; then
    lang="$(getprop persist.sys.language 2>/dev/null)"
    country="$(getprop persist.sys.country 2>/dev/null)"
    [ -z "$lang" ] && lang="$(getprop ro.product.locale.language 2>/dev/null)"
    [ -z "$country" ] && country="$(getprop ro.product.locale.region 2>/dev/null)"
    if [ -n "$lang" ] && [ -n "$country" ]; then
        loc="${lang}-${country}"
    else
        loc="$lang"
    fi
fi

# Keep only characters that can appear in a locale tag (letters, digits, '-', '_', '+').
loc="$(printf '%s' "$loc" | tr -cd 'A-Za-z0-9_+-' | cut -c1-32)"
[ -n "$loc" ] || exit 0

printf '%s\n' "$loc" > "$DATA_DIR/ui_lang_device.tmp" 2>/dev/null &&
    mv -f "$DATA_DIR/ui_lang_device.tmp" "$DATA_DIR/ui_lang_device" 2>/dev/null
chmod 0644 "$DATA_DIR/ui_lang_device" 2>/dev/null
command -v ui_print >/dev/null 2>&1 && ui_print "- WebUI language: device locale ${loc}"
exit 0
