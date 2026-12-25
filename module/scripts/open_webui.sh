#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# Opens the IHateAds WebUI in the root manager it was just installed from (KernelSU and its
# forks, APatch), so the user lands on the live setup progress instead of the manager's
# "Reboot" screen (no reboot is needed). Only when that manager app is on screen, i.e. the
# install was started there; a command-line install (ksud/apd/magisk) opens nothing.
# Never fails: every step is best effort, nothing is retried.
# Start time of this script (clock ticks since boot), read first: the daemon started by the
# install comes after it, an old one being replaced came before it.
MY_START="$(cut -d' ' -f22 /proc/$$/stat 2>/dev/null)"
[ -n "$MY_START" ] || MY_START=0
sleep 1
MODID="ihateads"
NAME="IHateAds"

top="$(dumpsys activity activities 2>/dev/null | awk '/^Display #/ { d = $2 } /topResumedActivity|mResumedActivity/ { if (d == "#0") { print; f = 1; exit } if (a == "") a = $0 } END { if (!f && a != "") print a }')"
pkg="$(printf '%s' "$top" | grep -o '[A-Za-z][A-Za-z0-9_.]*/[A-Za-z0-9_.$]*' | head -n 1)"
pkg="${pkg%%/*}"
[ -n "$pkg" ] || exit 0

# Open once the NEW daemon (started after this script) has its WebUI port open, so the page
# does not start on an old daemon that is about to stop or on an "unreachable" state. The port
# only opens while the WebUI is used (issue #28), so it is asked to open (--wake-api waits up
# to 5 s until it accepts connections). Give up waiting after 20 s and open anyway.
BIN="/data/adb/modules/${MODID}/bin/ihateadsd"
new_daemon_up() {
    for p in $(pidof ihateadsd 2>/dev/null); do
        st="$(cut -d' ' -f22 "/proc/$p/stat" 2>/dev/null)"
        [ -n "$st" ] && [ "$st" -gt "$MY_START" ] || continue
        "$BIN" --wake-api </dev/null >/dev/null 2>&1 && return 0
    done
    return 1
}
i=0
while [ "$i" -lt 40 ]; do
    if new_daemon_up; then
        sleep 1
        break
    fi
    sleep 0.5
    i=$((i + 1))
done

# Still on that manager? If the user moved on to another app meanwhile, open nothing.
top="$(dumpsys activity activities 2>/dev/null | awk '/^Display #/ { d = $2 } /topResumedActivity|mResumedActivity/ { if (d == "#0") { print; f = 1; exit } if (a == "") a = $0 } END { if (!f && a != "") print a }')"
case "$top" in
    *" ${pkg}/"*) ;;
    *) exit 0 ;;
esac

# WebUI activity of each manager family. KernelSU and its forks read the module id from the
# link's ?id= query (a path form is ignored and the screen closes); APatch reads the extras.
for entry in \
    "org.bakasu.bakasu.ui.webui.WebUIActivity,kernelsu://webui?id=${MODID}" \
    "me.weishu.kernelsu.ui.webui.WebUIActivity,kernelsu://webui?id=${MODID}" \
    "com.rifsxd.ksunext.ui.webui.WebUIActivity,kernelsu://webui?id=${MODID}" \
    "com.sukisu.ultra.ui.webui.WebUIActivity,kernelsu://webui?id=${MODID}" \
    "com.sukisu.nova.ui.webui.WebUIActivity,kernelsu://webui?id=${MODID}" \
    "me.bmax.apatch.ui.WebUIActivity,apatch://webui/${MODID}"; do
    cls="${entry%%,*}"
    uri="${entry#*,}"
    out="$(am start -n "${pkg}/${cls}" -a android.intent.action.VIEW -d "$uri" \
        --es id "$MODID" --es name "$NAME" 2>&1)"
    case "$out" in
        *Error*|*error*|*Exception*) continue ;;
        *) exit 0 ;;
    esac
done
exit 0
