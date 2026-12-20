#!/system/bin/sh
# Opens the IHateAds WebUI in the root manager it was just installed from (KernelSU and its
# forks, APatch), so the user lands on the live setup progress instead of the manager's
# "Reboot" screen (no reboot is needed). Only when that manager app is on screen, i.e. the
# install was started there; a command-line install (ksud/apd/magisk) opens nothing.
# Never fails: every step is best effort, nothing is retried.
MODID="ihateads"
NAME="IHateAds"

top="$(dumpsys activity activities 2>/dev/null | grep -m 1 -E 'topResumedActivity|mResumedActivity')"
pkg="$(printf '%s' "$top" | grep -o '[A-Za-z][A-Za-z0-9_.]*/[A-Za-z0-9_.$]*' | head -n 1)"
pkg="${pkg%%/*}"
[ -n "$pkg" ] || exit 0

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
