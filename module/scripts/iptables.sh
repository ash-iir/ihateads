#!/system/bin/sh
export PATH="/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"; unset LD_PRELOAD LD_LIBRARY_PATH
# IHateAds iptables / ip6tables traffic redirection manager
# Usage: iptables.sh {start|stop|reload|sync|status|grant|grant-package|grant-foreground}
#
# Fail-open design (v1.0.103):
# - A redirect is only installed for a listener that is verified to be bound by the
#   running ihateadsd (socket inode in /proc/net/* owned by the daemon's fds). A dead or
#   missing listener means "leave that traffic untouched", never "send it to nothing".
# - The DoT/DoQ (853) reject is skipped when Android Private DNS is in strict
#   (hostname) mode, or when the mode cannot be read: strict mode never falls back to
#   port 53, so rejecting 853 there would take DNS down for the whole phone.
# - `start`/`reload` rebuild each chain in place (no full teardown first) and only
#   insert a hook jump when it is missing, so a reload no longer opens a window with
#   no rules at all. A partially rebuilt chain always intercepts LESS, never more.
# - `sync` (run by the daemon every 30 s and by the supervisor) re-checks listeners,
#   the Private DNS mode, the config and every hook jump, and re-applies on drift.

DATA_DIR="${IHATEADS_DATA_DIR:-/data/adb/ihateads}"
CONFIG_FILE="${DATA_DIR}/config.json"

DNS_CHAIN="IHATEADS_DNS"
HTTP_CHAIN="IHATEADS_HTTP"
# LAN / link-local / CGNAT destinations are never MITM'd (review https #4): routers, NAS,
# printers and carrier services use self-signed or private certificates.
LAN_V4="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10"
LAN_V6="fc00::/7 fe80::/10"
DOT_CHAIN="IHATEADS_DOT"
# DoH3 providers Android's DnsResolver upgrades to in Automatic Private DNS mode when the
# network hands out one of these IPs (copy of DnsResolver mAvailableDoHProviders). netd then
# sends every system DNS query as HTTP/3 over UDP 443, past the port-53 redirect. Rejecting
# UDP 443 to them (all uids, Off/Automatic mode only) makes it fall back to port 53.
DOH3_PROVIDERS_V4="8.8.8.8 8.8.4.4 104.16.248.249 104.16.249.249"
DOH3_PROVIDERS_V6="2001:4860:4860::8888 2001:4860:4860::8844 2001:4860:4860::64 2001:4860:4860::6464 2606:4700::6810:f8f9 2606:4700::6810:f9f9"
# Opt-in "Block DoH bypass" (review module #6b): QUIC / DoH3 (UDP 443) from apps rejected so
# browsers and apps fall back to TCP; never applied to root/netd (Android Private DNS).
QUIC_CHAIN="IHATEADS_QUIC"
# Opt-in "Block ads in apps that skip DNS" (sni_block): new TCP 443 / 80 connections of apps
# that are not HTTPS-filtered go to ihateadsd's SNI check listener, which resets a connection
# to a blocked name and passes every other one through unchanged (src/sniblock.rs).
SNI_CHAIN="IHATEADS_SNI"
FW_CHAIN="IHATEADS_FW"
WG_IF="wg_ihateads"
DNS6M_CHAIN="IHATEADS_DNS6M"
DNS6T_CHAIN="IHATEADS_DNS6T"
# filter INPUT guard: the IPv6 DNS listener binds [::]:DNS6_PORT (needed for TPROXY),
# so drop anything that does not arrive on loopback (no open resolver on LAN/carrier).
DNS6IN_CHAIN="IHATEADS_DNS6IN"
DNS6_BLK_LEGACY="IHATEADS_DNS6_BLK"
MSS_CHAIN="IHATEADS_MSS"
TTL_CHAIN="IHATEADS_TTL"
# Local port gate (issue #28): the daemon listens on loopback (WebUI API, DNS, HTTPS filtering,
# SNI check). Without a gate any app can connect to those ports directly (even with no token)
# and so learn that IHateAds is installed. Direct loopback connections to them are only let
# through for root / system / shell, the daemon's GID, the root-manager / WebUI host apps and
# the short grants the Action button and the WebUI's root bridge ask for; traffic the redirect
# rules send there always passes. Every other app gets exactly what a closed port answers.
API_CHAIN="IHATEADS_API"

# Marks live above Android's own socket-mark bits (netId 16 bits + flags = bits 0-20), so an
# app's normal mark (its network's netId, which grows with every reconnect) can never equal
# one of ours. Before v1.0.131 they were 0x1ad-0x1af = netIds 429-431 (review: fwmark clash).
TPROXY_MARK="0x35a00000"
TPROXY_TABLE="197"
TPROXY_PREF="9999"

# Defaults (overridden by config.json if present)
ENABLED="true"
DNS_PORT="15353"
DNS6_PORT="15355"
HTTP_PORT="15354"
SNI_PORT="15356"
API_PORT="15380"
SNI_BLOCK="false"
# proxy.route_https / proxy.vpn_mode (WireGuard), read only while sni_block is on
PROXY_ROUTE_HTTPS="true"
PROXY_VPN_MODE="exclude"
SNI_FW_UIDS=""
HTTPS_MITM_ENABLED="false"
# Issue #17: "system_ca_trust": false in config.json (or the disable_ca file) = no CA trust.
CA_TRUST="true"
CA_DISABLE_FLAG="${DATA_DIR}/disable_ca"
BLOCK_DOH_BYPASS="false"
# Opt-in "Filter DNS inside other VPNs" (filter_vpn_dns, issue #34): see add_dns_vpn_returns.
FILTER_VPN_DNS="false"
# Issue #35: with the switch on and Private DNS in strict (hostname) mode the general
# port-853 reject stays off (it would cut the phone's DNS), but port 853 that would
# leave through another VPN's tunnel interface is still rejected, tunnel-only.
DOT_TUNNEL_ONLY=0
HTTPS_UIDS=""
EXCLUDED_UIDS=""
DNS_DIRECT_UIDS=""
# Bypass apps that are VPN apps: their own DNS skips the port-53 redirect (see vpn_app_ids).
VPN_DNS_UIDS=""
GAMING_UIDS=""
QUIC_OK_UIDS=""
EXTRA_PORTS=""
NEVER_RANGES=""
NEVER_V4=""
NEVER_V6=""
FIREWALL_RULES=""
# Root-manager / WebUI host apps whose WebUI talks to the API (keep in sync with
# TOKEN_TRUSTED_PACKAGES in src/api.rs and the managers in scripts/open_webui.sh).
API_TRUSTED_PACKAGES="me.weishu.kernelsu com.rifsxd.ksunext com.sukisu.ultra com.sukisu.nova org.bakasu.bakasu com.resukisu.resukisu me.bmax.apatch com.topjohnwu.magisk io.github.vvb2060.magisk io.github.huskydg.magisk io.github.a13e300.ksuwebui com.dergoogler.mmrl com.dergoogler.mmrl.wx"
# Opt-out: with this file present the API port is left open to every local app (pre-1.0.133).
API_OPEN_FLAG="${DATA_DIR}/webui_open_access"
# Trusted Wi-Fi (daemon, RAM only): space separated parts to pause on this network (dns https fw).
TRUSTED_FLAG="${IHATEADS_TRUSTED_FLAG:-/dev/.ihateads_trusted}"
# Dedicated daemon GID bypassed to prevent redirect loops without bypassing netd (UID 0 / GID 0)
BYPASS_GID="${IHATEADS_BYPASS_GID:-19999}"

PID_FILE="${DATA_DIR}/ihateadsd.pid"
# RAM-only runtime files (overridable for off-device tests only).
RUN_DIR="${IHATEADS_RUN_DIR:-/dev}"
# Daemon pid on tmpfs (written by service.sh next to the legacy file on /data).
NET_PLAN="${RUN_DIR}/.ihateads_limits"
NET_MARKER="${RUN_DIR}/.ihateads_peers"
NET_RANGES=""
NET_PEERS=""
RUN_PID_FILE="${RUN_DIR}/.ihateads_daemon.pid"
# Temporary API grants, one "<uid> <expiry epoch s>" per line (RAM only, gone on reboot).
API_GRANTS_FILE="${RUN_DIR}/.ihateads_api_grants"
PACKAGES_LIST="${IHATEADS_PACKAGES_LIST:-/data/system/packages.list}"
# Applied-state record used by `sync` to detect drift.
STATE_FILE="${RUN_DIR}/.ihateads_ipt.state"
# Cached Private DNS mode: "<settings mtime> <mode> <checked_at>"
PDNS_CACHE="${RUN_DIR}/.ihateads_pdns.cache"
# Resolved IPs of a custom Private DNS hostname: "<hostname> <uptime s> <ip>..."
PDNS_IPS_CACHE="${RUN_DIR}/.ihateads_pdns_ips"
SETTINGS_GLOBAL="/data/system/users/0/settings_global.xml"
# DNS / DoT of VPN apps and tunnels goes to the VPN's own resolver (NET #6), unless the user
# turns on "Filter DNS inside other VPNs" (filter_vpn_dns, see add_dns_vpn_returns).
VPN_IFACES="tun+ ppp+ ipsec+"
# App ids of the installed VPN apps: "2 <packages.list mtime size>" on line 1, the ids on line 2.
VPN_APPS_CACHE="${RUN_DIR}/.ihateads_vpnapps"

# Detect iptables wait flag support
IPT_WAIT=""
# From the help text, not from a list command: that one fails when netd holds the xtables lock
# for over 5 s at boot and would drop -w for the whole run.
if iptables --help 2>&1 | grep -q -- '--wait'; then
    IPT_WAIT="-w 5"
elif iptables -w 5 -L -n >/dev/null 2>&1; then
    IPT_WAIT="-w 5"
fi

# True if /proc/<pid>/cmdline contains <text>. Uses `cat` in a command substitution
# (NUL bytes are dropped, so "sh\0/x/supervise.sh" reads "sh/x/supervise.sh").
# Never `tr '\0' ' ' < /proc/<pid>/cmdline`: if <pid> exits after the redirect opened
# the file, every read() returns ESRCH and toybox tr (Android's /system/bin/tr) loops
# on read() == -1 forever at 100% CPU (seen on CPH2653: 10 h CPU under iptables.sh sync).
pid_cmdline_has() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    _pch_c="$(cat "/proc/$1/cmdline" 2>/dev/null)"
    case "$_pch_c" in *"$2"*) return 0 ;; esac
    return 1
}

# IPT_ADD_ERR is set when a rule append/insert fails (xtables lock timeout after -w 5,
# missing match module, ...). A redirect is only added after every bypass RETURN in front of
# it went in (review a5 #2): a missing GID / loopback RETURN with the REDIRECT present would
# loop the daemon's own upstream DNS back into itself = DNS down for the whole phone.
IPT_ADD_ERR=0
ipt4() {
    iptables $IPT_WAIT "$@"
    _ipt_rc=$?
    if [ "$_ipt_rc" -ne 0 ]; then
        case " $* " in *" -A "*|*" -I "*) IPT_ADD_ERR=1 ;; esac
    fi
    return "$_ipt_rc"
}

ipt6() {
    ip6tables $IPT_WAIT "$@"
    _ipt_rc=$?
    if [ "$_ipt_rc" -ne 0 ]; then
        case " $* " in *" -A "*|*" -I "*) IPT_ADD_ERR=1 ;; esac
    fi
    return "$_ipt_rc"
}

# redirect_guard <what>: 0 when every bypass rule before the redirect was added.
redirect_guard() {
    [ "$IPT_ADD_ERR" -eq 0 ] && return 0
    echo "[ihateads-iptables] could not add every bypass rule for $1; redirect left out (fail open), next sync retries." >&2
    return 1
}

has_ip6_nat() {
    command -v ip6tables >/dev/null 2>&1 && ipt6 -t nat -L OUTPUT -n >/dev/null 2>&1
}

has_ip6_mangle() {
    command -v ip6tables >/dev/null 2>&1 && ipt6 -t mangle -L OUTPUT -n >/dev/null 2>&1
}

has_ip6_filter() {
    command -v ip6tables >/dev/null 2>&1 && ipt6 -t filter -L OUTPUT -n >/dev/null 2>&1
}

# Pure POSIX awk top-level JSON extractor (handles minified & pretty-printed JSON,
# ignores nested keys like filter_lists[*].enabled by tracking brace depth == 1).
json_get_top_scalar() {
    key="$1"
    [ -f "$CONFIG_FILE" ] || return 0
    awk -v target="$key" '
    BEGIN {
        depth = 0; in_str = 0; esc = 0;
        content = "";
    }
    { content = content $0 " "; }
    END {
        n = length(content);
        i = 1;
        while (i <= n) {
            c = substr(content, i, 1);
            if (in_str) {
                if (esc) { esc = 0; }
                else if (c == "\\") { esc = 1; }
                else if (c == "\"") { in_str = 0; }
                i++;
                continue;
            }
            if (c == "\"") {
                j = i + 1;
                s = "";
                while (j <= n) {
                    cj = substr(content, j, 1);
                    if (cj == "\\") { j += 2; continue; }
                    if (cj == "\"") { break; }
                    s = s cj;
                    j++;
                }
                i = j + 1;
                if (depth == 1 && s == target) {
                    while (i <= n && substr(content, i, 1) ~ /[ \t\r\n]/) i++;
                    if (substr(content, i, 1) == ":") {
                        i++;
                        while (i <= n && substr(content, i, 1) ~ /[ \t\r\n]/) i++;
                        val = "";
                        while (i <= n && substr(content, i, 1) ~ /[A-Za-z0-9_.-]/) {
                            val = val substr(content, i, 1);
                            i++;
                        }
                        print val;
                        exit 0;
                    }
                }
                continue;
            }
            if (c == "{") depth++;
            else if (c == "}") depth--;
            i++;
        }
    }' "$CONFIG_FILE" 2>/dev/null
}

# json_get_top_scalars <key>...: like json_get_top_scalar for several keys in ONE pass over the
# config (the char-by-char walk is the expensive part). Prints "<key>=<value>" for the first
# top-level occurrence of each key that is present; missing keys print nothing.
json_get_top_scalars() {
    [ -f "$CONFIG_FILE" ] || return 0
    awk -v targets="$*" '
    BEGIN {
        nt = split(targets, tl, " ");
        for (t = 1; t <= nt; t++) want[tl[t]] = 1;
        seen = 0; depth = 0; in_str = 0; esc = 0;
        content = "";
    }
    { content = content $0 " "; }
    END {
        n = length(content);
        i = 1;
        while (i <= n) {
            c = substr(content, i, 1);
            if (in_str) {
                if (esc) { esc = 0; }
                else if (c == "\\") { esc = 1; }
                else if (c == "\"") { in_str = 0; }
                i++;
                continue;
            }
            if (c == "\"") {
                j = i + 1;
                s = "";
                while (j <= n) {
                    cj = substr(content, j, 1);
                    if (cj == "\\") { j += 2; continue; }
                    if (cj == "\"") { break; }
                    s = s cj;
                    j++;
                }
                i = j + 1;
                if (depth == 1 && (s in want) && !(s in got)) {
                    while (i <= n && substr(content, i, 1) ~ /[ \t\r\n]/) i++;
                    if (substr(content, i, 1) == ":") {
                        i++;
                        while (i <= n && substr(content, i, 1) ~ /[ \t\r\n]/) i++;
                        val = "";
                        while (i <= n && substr(content, i, 1) ~ /[A-Za-z0-9_.-]/) {
                            val = val substr(content, i, 1);
                            i++;
                        }
                        print s "=" val;
                        got[s] = 1;
                        if (++seen >= nt) exit 0;
                    }
                }
                continue;
            }
            if (c == "{") depth++;
            else if (c == "}") depth--;
            i++;
        }
    }' "$CONFIG_FILE" 2>/dev/null
}

# Stripped config of the current run (set by load_config): the json_get_* readers below share
# one read + strip instead of each running cat | tr | awk over the whole file.
IPT_JSON_CACHE=""
IPT_JSON_CACHED=0

# Strip "userscripts":[...] from single-line JSON so embedded JS/strings cannot shadow top-level keys.
json_strip_userscripts() {
    if [ "$IPT_JSON_CACHED" = 1 ]; then
        printf '%s\n' "$IPT_JSON_CACHE"
        return 0
    fi
    [ -f "$CONFIG_FILE" ] || return 0
    cat "$CONFIG_FILE" 2>/dev/null | tr -d '\r\n' | awk '
    {
        s = $0
        if (!match(s, /"userscripts"[[:space:]]*:[[:space:]]*\[/)) {
            print s
            next
        }
        prefix = substr(s, 1, RSTART - 1)
        rest = substr(s, RSTART + RLENGTH)
        depth = 1; in_str = 0; esc = 0; n = length(rest); end_pos = n
        for (i = 1; i <= n; i++) {
            c = substr(rest, i, 1)
            if (in_str) {
                if (esc) esc = 0
                else if (c == "\\") esc = 1
                else if (c == "\"") in_str = 0
            } else {
                if (c == "\"") in_str = 1
                else if (c == "[") depth++
                else if (c == "]") {
                    depth--
                    if (depth == 0) { end_pos = i; break }
                }
            }
        }
        print prefix "\"userscripts\":[]" substr(rest, end_pos + 1)
    }'
}

json_get_uint_array() {
    key="$1"
    [ -f "$CONFIG_FILE" ] || return 0
    # Device test 2026-12-12 (v1.0.106-canary.1): the old `sed 's/.*"key"...'` on the one-line
    # 15 KB config took ~2 s per call on toybox sed (10 s under load), 3 calls per run = most
    # of the ~45 s it took to put the rules back after an install. index() is linear. Same
    # result: the LAST "key": [ ... ] occurrence (the old greedy `.*` picked the last one).
    json_strip_userscripts | awk -v k="\"$key\"" '
    {
        s = $0; pos = 1; out = ""; found = 0
        while ((j = index(substr(s, pos), k)) > 0) {
            at = pos + j - 1 + length(k)
            r = substr(s, at)
            if (match(r, /^[[:space:]]*:[[:space:]]*\[/)) {
                r = substr(r, RLENGTH + 1)
                e = index(r, "]")
                if (e > 0) { out = substr(r, 1, e - 1); found = 1 }
            }
            pos = at
        }
        if (found) print out
    }' \
        | tr ',' ' ' \
        | tr -cd '0-9 '
}

# Like json_get_uint_array, for a list of IP ranges ("10.8.0.0/16", "fd00::/8").
json_get_cidr_array() {
    json_get_uint_array_raw "$1" | tr ',' ' ' | tr -d '"' | tr -cd '0-9a-fA-F:./ '
}

json_get_uint_array_raw() {
    key="$1"
    [ -f "$CONFIG_FILE" ] || return 0
    json_strip_userscripts | awk -v k="\"$key\"" '
    {
        s = $0; pos = 1; out = ""; found = 0
        while ((j = index(substr(s, pos), k)) > 0) {
            at = pos + j - 1 + length(k)
            r = substr(s, at)
            if (match(r, /^[[:space:]]*:[[:space:]]*\[/)) {
                r = substr(r, RLENGTH + 1)
                e = index(r, "]")
                if (e > 0) { out = substr(r, 1, e - 1); found = 1 }
            }
            pos = at
        }
        if (found) print out
    }'
}

# Roaming on any SIM (gsm.operator.isroaming is "false,true" on dual-SIM phones).
fw_roaming() {
    case "$(getprop gsm.operator.isroaming 2>/dev/null)" in
        *true*) echo 1 ;;
        *) echo 0 ;;
    esac
}

# Rules that apply right now, one per line: "<uid> <block_wifi> <block_mobile> <block_lan>".
# A rule with a schedule (sched_days bitmask, Mon = bit 0) only applies inside its window;
# block_roaming blocks mobile data while roaming. The 30 s sync re-evaluates both.
# Focus mode (v1.0.147, "focus_mode":{"uids":[..],"sched_days","sched_start","sched_end","until"})
# blocks Wi-Fi and mobile data for its apps inside its window, or until the Unix time `until`
# ("Focus now"). A uid in both gets the union of the blocks, printed once.
json_get_firewall_rules() {
    [ -f "$CONFIG_FILE" ] || return 0
    _fw_dow="$(date +%u 2>/dev/null)"; case "$_fw_dow" in [1-7]) ;; *) _fw_dow=1 ;; esac
    _fw_h="$(date +%H 2>/dev/null)"; _fw_m="$(date +%M 2>/dev/null)"
    case "$_fw_h$_fw_m" in ''|*[!0-9]*) _fw_h=0; _fw_m=0 ;; esac
    _fw_min=$(( ${_fw_h#0} * 60 + ${_fw_m#0} ))
    _fw_now="$(date +%s 2>/dev/null)"; case "$_fw_now" in ''|*[!0-9]*) _fw_now=0 ;; esac
    json_strip_userscripts | awk -v dow="$_fw_dow" -v mins="$_fw_min" -v roam="$(fw_roaming)" -v now="$_fw_now" '
    function num(obj, key,   v) {
        if (match(obj, "\"" key "\"[[:space:]]*:[[:space:]]*[0-9]+")) { v = substr(obj, RSTART, RLENGTH); sub(/.*:[[:space:]]*/, "", v); return v + 0; }
        return 0;
    }
    function inwin(days, st, en,   on) {
        if (days <= 0) return 1;
        on = 0;
        if (int(days / (2 ^ (dow - 1))) % 2 == 1) {
            if (st == en) on = 1;
            else if (st < en) on = (mins >= st && mins < en);
            else on = (mins >= st || mins < en);
        }
        return on;
    }
    function add(uid, bw, bm, bl) {
        if (!(uid in W)) { order[++n] = uid; W[uid] = "false"; M[uid] = "false"; L[uid] = "false"; }
        if (bw == "true") W[uid] = "true";
        if (bm == "true") M[uid] = "true";
        if (bl == "true") L[uid] = "true";
    }
    { content = content $0 " "; }
    END {
        n = 0;
        if (match(content, /"firewall_rules"[[:space:]]*:[[:space:]]*\[/)) {
            rest = substr(content, RSTART + RLENGTH);
            end_idx = index(rest, "]");
            arr = end_idx > 0 ? substr(rest, 1, end_idx - 1) : "";
            while (match(arr, /\{[^}]*\}/)) {
                obj = substr(arr, RSTART, RLENGTH);
                arr = substr(arr, RSTART + RLENGTH);
                uid = ""; bw = "false"; bm = "false"; bl = "false";
                if (match(obj, /"uid"[[:space:]]*:[[:space:]]*[0-9]+/)) {
                    u = substr(obj, RSTART, RLENGTH);
                    sub(/.*:[[:space:]]*/, "", u);
                    uid = u;
                }
                if (match(obj, /"block_wifi"[[:space:]]*:[[:space:]]*true/)) bw = "true";
                if (match(obj, /"block_mobile"[[:space:]]*:[[:space:]]*true/)) bm = "true";
                if (match(obj, /"block_lan"[[:space:]]*:[[:space:]]*true/)) bl = "true";
                if (roam == 1 && match(obj, /"block_roaming"[[:space:]]*:[[:space:]]*true/)) bm = "true";
                if (!inwin(num(obj, "sched_days"), num(obj, "sched_start"), num(obj, "sched_end"))) continue;
                if (uid != "" && (bw == "true" || bm == "true" || bl == "true")) add(uid, bw, bm, bl);
            }
        }
        if (match(content, /"focus_mode"[[:space:]]*:[[:space:]]*\{[^}]*\}/)) {
            fo = substr(content, RSTART, RLENGTH);
            until = num(fo, "until"); days = num(fo, "sched_days");
            active = (until > 0 && now > 0 && now < until) || (days > 0 && inwin(days, num(fo, "sched_start"), num(fo, "sched_end")));
            if (active && match(fo, /"uids"[[:space:]]*:[[:space:]]*\[[^]]*\]/)) {
                ul = substr(fo, RSTART, RLENGTH);
                sub(/^[^[]*\[/, "", ul); sub(/\]$/, "", ul);
                k = split(ul, parts, /[^0-9]+/);
                for (i = 1; i <= k; i++) if (parts[i] != "" && parts[i] + 0 >= 10000) add(parts[i] + 0, "true", "true", "false");
            }
        }
        for (i = 1; i <= n; i++) { u = order[i]; print u " " W[u] " " M[u] " " L[u]; }
    }' 2>/dev/null
}

# Scalar <key> inside the top-level "proxy":{...} object (no nested objects there), quotes
# stripped; empty when missing.
json_get_proxy_token() {
    [ -f "$CONFIG_FILE" ] || return 0
    json_strip_userscripts | awk -v k="\"$1\"" '
    {
        s = $0
        if (!match(s, /"proxy"[[:space:]]*:[[:space:]]*\{/)) exit 0
        r = substr(s, RSTART + RLENGTH)
        e = index(r, "}")
        if (e > 0) r = substr(r, 1, e - 1)
        j = index(r, k)
        if (j == 0) exit 0
        r = substr(r, j + length(k))
        if (!match(r, /^[[:space:]]*:[[:space:]]*/)) exit 0
        r = substr(r, RLENGTH + 1)
        sub(/^"/, "", r)
        if (match(r, /^[A-Za-z0-9_.-]+/)) print substr(r, 1, RLENGTH)
        exit 0
    }' 2>/dev/null
}

# Extract enabled SNI proxy rule UIDs from "sni_proxy_rules":[...]
json_get_sni_proxy_uids() {
    [ -f "$CONFIG_FILE" ] || return 0
    json_strip_userscripts | awk '
    { content = content $0 " "; }
    END {
        if (!match(content, /"sni_proxy_rules"[[:space:]]*:[[:space:]]*\[/)) exit 0;
        rest = substr(content, RSTART + RLENGTH);
        depth = 1; in_str = 0; esc = 0; n = length(rest); end_pos = n;
        for (i = 1; i <= n; i++) {
            c = substr(rest, i, 1);
            if (in_str) {
                if (esc) esc = 0;
                else if (c == "\\") esc = 1;
                else if (c == "\"") in_str = 0;
            } else {
                if (c == "\"") in_str = 1;
                else if (c == "[") depth++;
                else if (c == "]") {
                    depth--;
                    if (depth == 0) { end_pos = i; break; }
                }
            }
        }
        arr = substr(rest, 1, end_pos - 1);
        while (match(arr, /\{[^}]*\}/)) {
            obj = substr(arr, RSTART, RLENGTH);
            arr = substr(arr, RSTART + RLENGTH);
            if (match(obj, /"enabled"[[:space:]]*:[[:space:]]*false/)) continue;
            if (match(obj, /"uids"[[:space:]]*:[[:space:]]*\[[^\]]*\]/)) {
                u = substr(obj, RSTART, RLENGTH);
                sub(/.*\[/, "", u);
                sub(/\].*/, "", u);
                gsub(/[^0-9]+/, " ", u);
                out = out " " u;
            }
        }
        print out;
    }' 2>/dev/null
}

load_config() {
    IPT_JSON_CACHED=0
    IPT_JSON_CACHE=""
    if [ -f "$CONFIG_FILE" ]; then
        IPT_JSON_CACHE="$(json_strip_userscripts)"
        IPT_JSON_CACHED=1
        # Every top-level scalar in one pass (same first-occurrence, depth-1 rule as
        # json_get_top_scalar). Values only ever contain [A-Za-z0-9_.-].
        _lc_out="$(json_get_top_scalars enabled dns_port dns6_port http_port https_mitm_enabled \
            system_ca_trust block_doh_bypass sni_block sni_block_port api_port filter_vpn_dns)"
        _lc_ifs="$IFS"
        IFS='
'
        for _lc_line in $_lc_out; do
            val="${_lc_line#*=}"
            case "$_lc_line" in
                enabled=*) [ -n "$val" ] && ENABLED="$val" ;;
                dns_port=*) [ -n "$val" ] && DNS_PORT="$val" ;;
                dns6_port=*) [ -n "$val" ] && DNS6_PORT="$val" ;;
                http_port=*) [ -n "$val" ] && HTTP_PORT="$val" ;;
                https_mitm_enabled=*) [ -n "$val" ] && HTTPS_MITM_ENABLED="$val" ;;
                system_ca_trust=*) [ -n "$val" ] && CA_TRUST="$val" ;;
                block_doh_bypass=*) [ -n "$val" ] && BLOCK_DOH_BYPASS="$val" ;;
                filter_vpn_dns=*) [ "$val" = "true" ] && FILTER_VPN_DNS="true" ;;
                sni_block=*) [ -n "$val" ] && SNI_BLOCK="$val" ;;
                sni_block_port=*) case "$val" in ''|0|*[!0-9]*) ;; *) SNI_PORT="$val" ;; esac ;;
                api_port=*) case "$val" in ''|0|*[!0-9]*) ;; *) API_PORT="$val" ;; esac ;;
            esac
        done
        IFS="$_lc_ifs"

        HTTPS_UIDS="$(json_get_uint_array https_uids)"
        SNI_PROXY_UIDS="$(json_get_sni_proxy_uids)"
        EXCLUDED_UIDS="$(expand_uids_all_users "$(json_get_uint_array excluded_uids)")"
        DNS_DIRECT_UIDS="$(expand_uids_all_users "$(json_get_uint_array dns_direct_uids)")"
        VPN_DNS_UIDS="$(vpn_bypass_uids)"
        GAMING_UIDS="$(expand_uids_all_users "$(json_get_uint_array gaming_uids)")"
        QUIC_OK_UIDS="$(expand_uids_all_users "$(json_get_uint_array quic_allowed_uids)")"
        EXTRA_PORTS="$(json_get_uint_array https_extra_ports)"
        NEVER_RANGES="$(json_get_cidr_array never_filter_ranges)"
        NEVER_V4="$(for r in $NEVER_RANGES; do case "$r" in *:*) ;; *) printf '%s ' "$r" ;; esac; done)"
        NEVER_V6="$(for r in $NEVER_RANGES; do case "$r" in *:*) printf '%s ' "$r" ;; esac; done)"
        FIREWALL_RULES="$(json_get_firewall_rules)"
        if [ "$SNI_BLOCK" = "true" ]; then
            val="$(json_get_proxy_token route_https | tr -cd 'a-z')"
            PROXY_ROUTE_HTTPS="${val:-true}"
            val="$(json_get_proxy_token vpn_mode | tr -cd 'a-z')"
            PROXY_VPN_MODE="${val:-exclude}"
            # Apps with a per-app firewall rule are never redirected: the firewall matches the
            # app's own packets, which a redirect would turn into loopback + daemon traffic.
            SNI_FW_UIDS="$(expand_uids_all_users "$(printf '%s\n' "$FIREWALL_RULES" | awk '{print $1}' | tr '\n' ' ')")"
        fi
    fi
    # Issue #17: without the IHateAds CA in the system trust store, MITM would only break TLS
    # for the selected apps, so the TCP/443 redirect for HTTPS apps is never installed.
    # SNI-proxy rules (no decryption) keep working.
    TRUSTED_PAUSE=""
    [ -r "$TRUSTED_FLAG" ] && TRUSTED_PAUSE=" $(head -c 64 "$TRUSTED_FLAG" 2>/dev/null | tr -cd 'a-z ') "
    [ -e "$CA_DISABLE_FLAG" ] && CA_TRUST="false"
    [ "$CA_TRUST" = "false" ] && HTTPS_MITM_ENABLED="false"
    # Trust switched on is not enough: the 443 redirect is only installed once the CURRENT
    # IHateAds CA is really in the system trust store apps are forked from (zygote). If
    # injection failed or has not run yet (no nsenter, CA regenerated, APEX mount failed),
    # MITM stays off and the daemon's 30 s sync adds the redirect once the CA shows up.
    CA_PRESENT="n/a"
    if [ "$HTTPS_MITM_ENABLED" = "true" ]; then
        if ca_in_trust_store; then
            CA_PRESENT=1
        else
            CA_PRESENT=0
            HTTPS_MITM_ENABLED="false"
            echo "[ihateads-iptables] IHateAds CA not found in the system trust store; HTTPS MITM redirect (TCP/443) skipped to avoid TLS errors." >&2
        fi
    fi
}

# 0 when the IHateAds CA exported to <data>/cacerts/*.0 is present, byte-identical, in the
# CA store of the zygote mount namespace (APEX Conscrypt store on Android 14+, else
# /system/etc/security/cacerts). Read-only. IHATEADS_CA_REF_ROOTS overrides the roots to look
# in (off-device tests only).
ca_in_trust_store() {
    # Conscrypt reads the APEX store only on Android 14+ (SDK 34); 11-13 with an updated
    # Conscrypt module have the folder but keep reading /system. Unknown SDK -> APEX if present.
    _sdk="${IHATEADS_SDK:-$(getprop ro.build.version.sdk 2>/dev/null)}"
    _apex_ok=1
    case "$_sdk" in ''|*[!0-9]*) ;; *) [ "$_sdk" -ge 34 ] || _apex_ok=0 ;; esac
    _roots="${IHATEADS_CA_REF_ROOTS:-}"
    if [ -z "$_roots" ]; then
        for _zp in $(pidof zygote64 2>/dev/null) $(pidof zygote 2>/dev/null); do
            # Only a zygote root we can actually read (SELinux may hide it from some contexts).
            [ -d "/proc/$_zp/root/system" ] && _roots="$_roots /proc/$_zp/root"
        done
        # Fallback: our own mount namespace (init's; cacert.sh injects it in the same phase).
        [ -n "$_roots" ] || _roots="/"
    fi
    for _cert in "$DATA_DIR"/cacerts/*.0; do
        [ -f "$_cert" ] || continue
        _cn="${_cert##*/}"
        for _r in $_roots; do
            if [ "$_apex_ok" -eq 1 ] && [ -d "$_r/apex/com.android.conscrypt/cacerts" ]; then
                _store="$_r/apex/com.android.conscrypt/cacerts"
            else
                _store="$_r/system/etc/security/cacerts"
            fi
            [ -f "$_store/$_cn" ] || continue
            if command -v cmp >/dev/null 2>&1; then
                cmp -s "$_cert" "$_store/$_cn" && return 0
            else
                [ "$(cat "$_cert" 2>/dev/null)" = "$(cat "$_store/$_cn" 2>/dev/null)" ] && return 0
            fi
        done
    done
    return 1
}

# Android user ids present on the device (0 always first). Work profile, clone apps,
# Private Space and secondary users run the same app under <user>*100000 + appid.
list_user_ids() {
    echo 0
    for d in /data/system/users/[0-9]*; do
        [ -d "$d" ] || continue
        u="${d##*/}"
        case "$u" in ''|*[!0-9]*) continue ;; esac
        [ "$u" = "0" ] && continue
        echo "$u"
    done | head -n 16
}

# Expand user-0 app UIDs to the same app in every user (NET #9). Only used for rules that
# intercept LESS (exclusions, gaming) or that the user asked for (per-app firewall);
# HTTPS MITM targets stay user-0 only because other users do not trust the IHateAds CA
# in their user store, so redirecting them would break their TLS.
expand_uids_all_users() {
    _list="$1"
    [ -n "$(echo "$_list" | tr -d ' ')" ] || return 0
    _users="$(list_user_ids)"
    for _uid in $_list; do
        case "$_uid" in ''|*[!0-9]*) continue ;; esac
        _app=$((_uid % 100000))
        if [ "$_app" -lt 10000 ]; then
            echo "$_uid"
            continue
        fi
        for _u in $_users; do
            echo $((_u * 100000 + _app))
        done
    done | sort -un | tr '\n' ' '
}

# Helper to add RETURN rules for all excluded_uids in a chain
add_excluded_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    for uid in $EXCLUDED_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -m owner --uid-owner "$uid" -j RETURN
    done
}

# Helper to add RETURN rules for the port-53 DNS redirect (issue #19). Bypass apps
# (excluded_uids) are NOT skipped here any more: their DNS still resolves through ihateadsd,
# which answers them unfiltered (no ad blocking) via the fast DoH/DoT upstream. Only apps on
# the separate "DNS direct" list send their own DNS straight to the network's DNS server.
add_dns_direct_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    for uid in $DNS_DIRECT_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -m owner --uid-owner "$uid" -j RETURN
    done
}

# App ids (10000-99999) of the installed VPN apps (a service for android.net.VpnService),
# space separated. Asked from the package manager only when packages.list changed (cached in
# RAM, one stat per sync otherwise); a failed query is not cached and leaves the list empty.
vpn_app_ids() {
    [ -r "$PACKAGES_LIST" ] || return 0
    _va_key="$(stat -c '%Y %s' "$PACKAGES_LIST" 2>/dev/null)"
    [ -n "$_va_key" ] || return 0
    # "2": format of this parser (v1.0.182 cached an empty list from the long output format).
    _va_key="2 $_va_key"
    if [ -r "$VPN_APPS_CACHE" ] && [ "$(sed -n 1p "$VPN_APPS_CACHE" 2>/dev/null)" = "$_va_key" ]; then
        sed -n 2p "$VPN_APPS_CACHE" 2>/dev/null
        return 0
    fi
    _va_out="$(vpn_service_query)"
    case "$_va_out" in *"ervices found"*) ;; *) return 0 ;; esac
    # --brief prints "<package>/<class>"; the long format (older Android) "packageName=<package>".
    _va_pkgs=" $(printf '%s\n' "$_va_out" | sed -n -e 's#^[[:space:]]*\([A-Za-z0-9_.]*\)/.*#\1#p' \
        -e 's#^[[:space:]]*packageName=\([A-Za-z0-9_.]*\).*#\1#p' | sort -u | tr '\n' ' ') "
    _va_ids="$(awk -v list="$_va_pkgs" '$2 ~ /^[0-9]+$/ && index(list, " " $1 " ") { a = $2 % 100000; if (a >= 10000) print a }' "$PACKAGES_LIST" 2>/dev/null | sort -un | tr '\n' ' ')"
    printf '%s\n%s\n' "$_va_key" "$_va_ids" > "$VPN_APPS_CACHE.tmp" 2>/dev/null &&
        mv -f "$VPN_APPS_CACHE.tmp" "$VPN_APPS_CACHE" 2>/dev/null
    echo "$_va_ids"
}

# Services that handle android.net.VpnService (bounded: the package manager can be slow at boot).
vpn_service_query() {
    command -v cmd >/dev/null 2>&1 || return 0
    if command -v timeout >/dev/null 2>&1; then
        timeout 5 cmd package query-services --brief -a android.net.VpnService 2>/dev/null
    else
        cmd package query-services --brief -a android.net.VpnService 2>/dev/null
    fi
}

# UIDs (every user) of Bypass apps that are VPN apps. A VPN app resolves its own servers while
# it connects; sent to ihateadsd, whose upstream may already be routed into the new tunnel,
# those lookups stall. Bypass apps get unfiltered answers anyway, so their DNS goes straight
# to the network (as with IHateAds off). Nothing changes for any other app.
vpn_bypass_uids() {
    [ -n "$(echo "$EXCLUDED_UIDS" | tr -d ' ')" ] || return 0
    _vb_ids=" $(vpn_app_ids) "
    [ -n "$(echo "$_vb_ids" | tr -d ' ')" ] || return 0
    for _vb_uid in $EXCLUDED_UIDS; do
        case "$_vb_uid" in ''|*[!0-9]*) continue ;; esac
        case "$_vb_ids" in *" $((_vb_uid % 100000)) "*) printf '%s ' "$_vb_uid" ;; esac
    done
}

# RETURN rules for the port-53 DNS chains only: Bypass VPN apps (see vpn_bypass_uids).
add_vpn_app_dns_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    for uid in $VPN_DNS_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -m owner --uid-owner "$uid" -j RETURN
    done
}

# Helper to add RETURN rules for all gaming_uids (skip HTTPS MITM / QUIC reject)
# RETURN rules for the user's "never filter" IP ranges (v4 or v6, by the command).
add_never_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    case "$cmd" in *6*) _nr="$NEVER_V6" ;; *) _nr="$NEVER_V4" ;; esac
    for net in $_nr; do $cmd -t "$table" -A "$chain" -d "$net" -j RETURN; done
}

# RETURN rules for apps whose QUIC (UDP 443) is never blocked.
add_quic_ok_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    for uid in $QUIC_OK_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -p udp --dport 443 -m owner --uid-owner "$uid" -j RETURN
    done
}

add_gaming_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    for uid in $GAMING_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -m owner --uid-owner "$uid" -j RETURN
    done
}

# RETURN rules for what the SNI check never touches beyond the Bypass / Gaming lists: the
# DNS-direct list, apps with a per-app firewall rule, and the system UIDs (app id < 10000) of
# the other Android users (the 10000+ UID range below would include them).
add_sni_exempt_returns() {
    cmd="$1"
    table="$2"
    chain="$3"
    add_dns_direct_returns "$cmd" "$table" "$chain"
    for uid in $SNI_FW_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -m owner --uid-owner "$uid" -j RETURN
    done
    for _su in $(list_user_ids); do
        case "$_su" in ''|0|*[!0-9]*) continue ;; esac
        $cmd -t "$table" -A "$chain" -m owner --uid-owner "$((_su * 100000))-$((_su * 100000 + 9999))" -j RETURN
    done
}

# ipt_retry <cmd> <args...>: run one teardown / listing command. Exit 4 is iptables'
# "resource problem", i.e. the xtables lock was still held after the -w wait (netd at boot or
# on a network switch): try twice more, 1 s apart, so a busy lock never ends a teardown early.
# Any other failure ("no such rule / chain") is final. Returns the last exit code.
ipt_retry() {
    _ir_n=0
    while :; do
        "$@"
        _ir_rc=$?
        { [ "$_ir_rc" -eq 4 ] && [ "$_ir_n" -lt 2 ]; } || return "$_ir_rc"
        _ir_n=$((_ir_n + 1))
        sleep 1
    done
}

# Remove all jumps from hook (default OUTPUT) to a chain, flush, and delete cleanly
cleanup_chain() {
    cmd="$1"
    table="$2"
    chain="$3"
    hook="${4:-OUTPUT}"

    while ipt_retry $cmd -t "$table" -D "$hook" -j "$chain" 2>/dev/null; do
        :
    done
    ipt_retry $cmd -t "$table" -F "$chain" 2>/dev/null || true
    ipt_retry $cmd -t "$table" -X "$chain" 2>/dev/null || true
    # Old copy kept live by prep_chain during a reload (module #9); normally gone already.
    case "$chain" in
        *_O) ;;
        *) if $cmd -t "$table" -S "${chain}_O" >/dev/null 2>&1; then
               cleanup_chain "$cmd" "$table" "${chain}_O" "$hook"
           fi ;;
    esac
}

# ---------------------------------------------------------------------------
# Reload without a gap (review module #9). Instead of flushing the live chain and
# rebuilding it (a window where traffic skips filtering, or meets a half-built chain),
# the live chain is renamed to <chain>_O. The hook jumps follow the rename, so the old
# rules keep working while a fresh <chain> is built. ensure_jump then inserts the jump to
# the new chain and retire_old_chain drops the old one. If the rename is not supported,
# fall back to the old flush-and-rebuild (same behaviour as before).
# Usage: prep_chain <cmd> <table> <chain> <hook>
# ---------------------------------------------------------------------------
prep_chain() {
    _pc_cmd="$1"; _pc_t="$2"; _pc_ch="$3"; _pc_hook="${4:-OUTPUT}"
    # Leftover of a killed reload: if the live chain also exists, the _O copy is stale.
    if $_pc_cmd -t "$_pc_t" -S "${_pc_ch}_O" >/dev/null 2>&1; then
        if $_pc_cmd -t "$_pc_t" -S "$_pc_ch" >/dev/null 2>&1; then
            cleanup_chain "$_pc_cmd" "$_pc_t" "${_pc_ch}_O" "$_pc_hook"
        else
            $_pc_cmd -t "$_pc_t" -E "${_pc_ch}_O" "$_pc_ch" 2>/dev/null || cleanup_chain "$_pc_cmd" "$_pc_t" "${_pc_ch}_O" "$_pc_hook"
        fi
    fi
    if [ "$(count_jumps "$_pc_cmd" "$_pc_t" "$_pc_hook" "$_pc_ch")" -gt 0 ] 2>/dev/null \
        && $_pc_cmd -t "$_pc_t" -E "$_pc_ch" "${_pc_ch}_O" 2>/dev/null; then
        $_pc_cmd -t "$_pc_t" -N "$_pc_ch" 2>/dev/null && return 0
        # Could not create the new chain: put the old one back and rebuild in place.
        $_pc_cmd -t "$_pc_t" -E "${_pc_ch}_O" "$_pc_ch" 2>/dev/null || true
    fi
    $_pc_cmd -t "$_pc_t" -N "$_pc_ch" 2>/dev/null || true
    $_pc_cmd -t "$_pc_t" -F "$_pc_ch"
}

retire_old_chain() {
    _rc_cmd="$1"; _rc_t="$2"; _rc_hook="$3"; _rc_ch="$4"
    case "$_rc_ch" in *_O) return 0 ;; esac
    $_rc_cmd -t "$_rc_t" -S "${_rc_ch}_O" >/dev/null 2>&1 || return 0
    while $_rc_cmd -t "$_rc_t" -D "$_rc_hook" -j "${_rc_ch}_O" 2>/dev/null; do :; done
    $_rc_cmd -t "$_rc_t" -F "${_rc_ch}_O" 2>/dev/null || true
    $_rc_cmd -t "$_rc_t" -X "${_rc_ch}_O" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Hook jumps: make-before-break. Insert only when missing (no delete+insert window),
# and drop duplicates left by older versions or races.
# ---------------------------------------------------------------------------
count_jumps() {
    cmd="$1"; table="$2"; hook="$3"; chain="$4"
    $cmd -t "$table" -S "$hook" 2>/dev/null | grep -c -- " -j ${chain}\$"
}

ensure_jump() {
    cmd="$1"; table="$2"; hook="$3"; chain="$4"; pos="${5:-1}"
    n="$(count_jumps "$cmd" "$table" "$hook" "$chain")"
    case "$n" in ''|*[!0-9]*) n=0 ;; esac
    if [ "$n" -eq 0 ]; then
        $cmd -t "$table" -I "$hook" "$pos" -j "$chain" 2>/dev/null \
            || $cmd -t "$table" -A "$hook" -j "$chain"
    else
        while [ "$n" -gt 1 ]; do
            $cmd -t "$table" -D "$hook" -j "$chain" 2>/dev/null || break
            n=$((n - 1))
        done
    fi
    # New chain is hooked in: drop the old copy kept live during the rebuild.
    retire_old_chain "$cmd" "$table" "$hook" "$chain"
    # Remember which hooks must exist so `sync` can restore them (netd flushes, OEM tools).
    EXPECTED_HOOKS="${EXPECTED_HOOKS}${cmd}:${table}:${hook}:${chain} "
}

# Set while a teardown is not verified complete (RAM only). The supervisor repeats the fail-open
# while it exists and no daemon runs, so a busy xtables lock can never leave a redirect to a
# dead daemon behind.
IPT_DIRTY="${RUN_DIR}/.ihateads_ipt.dirty"

# Prints "<cmd> <table> <hook>" for every hook that still jumps into an IHateAds chain (the
# WireGuard chains belong to wireguard.sh), or that could not be read because the xtables lock
# stayed busy. Empty output = the fail-open is complete.
stop_leftovers() {
    for _sl_cmd in ipt4 ipt6; do
        if [ "$_sl_cmd" = ipt6 ]; then
            command -v ip6tables >/dev/null 2>&1 || continue
        fi
        for _sl_th in nat:OUTPUT filter:OUTPUT filter:INPUT filter:FORWARD mangle:OUTPUT mangle:PREROUTING mangle:FORWARD mangle:POSTROUTING; do
            _sl_t="${_sl_th%%:*}"
            _sl_h="${_sl_th#*:}"
            _sl_out="$(ipt_retry "$_sl_cmd" -t "$_sl_t" -S "$_sl_h" 2>/dev/null)"
            _sl_rc=$?
            if [ "$_sl_rc" -eq 4 ]; then
                echo "$_sl_cmd $_sl_t $_sl_h (lock busy)"
                continue
            fi
            # Any other error: the table does not exist on this kernel, so nothing can hook it.
            [ "$_sl_rc" -eq 0 ] || continue
            if printf '%s\n' "$_sl_out" | grep -- ' -j IHATEADS_' | grep -qv -- ' -j IHATEADS_WG'; then
                echo "$_sl_cmd $_sl_t $_sl_h"
            fi
        done
    done
}

# Fail-open teardown, verified: the applied state is only forgotten once no hook jumps into an
# IHateAds chain any more. Returns 5 (and keeps IPT_DIRTY + STATE_FILE) when that could not be
# reached after one retry.
stop_rules() {
    : > "$IPT_DIRTY" 2>/dev/null
    stop_rules_once
    _sr_left="$(stop_leftovers)"
    if [ -n "$_sr_left" ]; then
        sleep 1
        stop_rules_once
        _sr_left="$(stop_leftovers)"
    fi
    if [ -n "$_sr_left" ]; then
        echo "[ihateads-iptables] could not remove every rule (xtables lock busy?):" $_sr_left "- will retry" >&2
        return 5
    fi
    rm -f "$STATE_FILE" "$IPT_DIRTY" 2>/dev/null
    return 0
}

stop_rules_once() {
    NET_PEERS=""
    network_peers
    # IPv4 teardown
    cleanup_chain ipt4 nat "$DNS_CHAIN" OUTPUT
    cleanup_chain ipt4 nat "$HTTP_CHAIN" OUTPUT
    cleanup_chain ipt4 filter "$HTTP_CHAIN" OUTPUT
    cleanup_chain ipt4 filter "$DOT_CHAIN" OUTPUT
    cleanup_chain ipt4 filter "$QUIC_CHAIN" OUTPUT
    cleanup_chain ipt4 nat "$SNI_CHAIN" OUTPUT
    cleanup_chain ipt4 filter "$FW_CHAIN" OUTPUT
    cleanup_chain ipt4 filter "$API_CHAIN" OUTPUT
    cleanup_chain ipt4 mangle "$MSS_CHAIN" FORWARD
    cleanup_chain ipt4 mangle "$TTL_CHAIN" POSTROUTING

    # IPv6 teardown (including mangle TPROXY + legacy DNS6_BLK cleanup)
    if command -v ip6tables >/dev/null 2>&1; then
        cleanup_chain ipt6 nat "$DNS_CHAIN" OUTPUT
        cleanup_chain ipt6 nat "$HTTP_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$HTTP_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$DOT_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$QUIC_CHAIN" OUTPUT
        cleanup_chain ipt6 nat "$SNI_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$FW_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$API_CHAIN" OUTPUT
        cleanup_chain ipt6 filter "$DNS6_BLK_LEGACY" OUTPUT
        cleanup_chain ipt6 mangle "$DNS6M_CHAIN" OUTPUT
        cleanup_chain ipt6 mangle "$DNS6T_CHAIN" PREROUTING
        cleanup_chain ipt6 mangle "$MSS_CHAIN" FORWARD
        cleanup_chain ipt6 mangle "$TTL_CHAIN" POSTROUTING
        cleanup_chain ipt6 filter "$DNS6IN_CHAIN" INPUT
    fi

    # IPv6 policy routing teardown
    cleanup_tproxy_route
    # Clean up legacy route from table 97 (Android local_network) without flushing table 97
    ip -6 route del local ::/0 dev lo table 97 2>/dev/null || true
}

cleanup_tproxy_route() {
    if command -v ip >/dev/null 2>&1; then
        while ip -6 rule del pref "$TPROXY_PREF" 2>/dev/null; do :; done
        ip -6 route flush table "$TPROXY_TABLE" 2>/dev/null || true
    fi
}

# ---------------------------------------------------------------------------
# Listener verification (fail open): only redirect to a socket that the running
# ihateadsd really owns. A port held by another module / an orphaned old daemon, or a
# listener that failed to bind, must never receive the phone's DNS or web traffic.
# ---------------------------------------------------------------------------
DAEMON_ALIVE=0
SOCK_INODES=" "

is_daemon_pid() {
    _p="$1"
    case "$_p" in ''|*[!0-9]*) return 1 ;; esac
    kill -0 "$_p" 2>/dev/null || return 1
    pid_cmdline_has "$_p" ihateadsd || return 1
    # A zombie owns no sockets
    _st="$(sed -n 's/^[0-9]* (.*) \([A-Za-z]\) .*/\1/p' "/proc/$_p/stat" 2>/dev/null)"
    [ "$_st" != "Z" ]
}

collect_daemon_sockets() {
    DAEMON_ALIVE=0
    SOCK_INODES=" "
    _pids=""
    for _pf in "$(cat "$RUN_PID_FILE" 2>/dev/null)" "$(cat "$PID_FILE" 2>/dev/null)"; do
        case " $_pids " in *" $_pf "*) continue ;; esac
        is_daemon_pid "$_pf" && _pids="$_pids $_pf"
    done
    for _p in $(pidof ihateadsd 2>/dev/null); do
        case " $_pids " in *" $_p "*) continue ;; esac
        is_daemon_pid "$_p" && _pids="$_pids $_p"
    done
    for _p in $_pids; do
        DAEMON_ALIVE=1
        _ino="$(ls -l "/proc/$_p/fd/" 2>/dev/null | sed -n 's/.*socket:\[\([0-9][0-9]*\)\].*/\1/p' | tr '\n' ' ')"
        SOCK_INODES="${SOCK_INODES}${_ino} "
    done
}

# listener_up <proc file> <port> <tcp:1|udp:0>
listener_up() {
    _file="$1"; _port="$2"; _tcp="$3"
    [ "$DAEMON_ALIVE" -eq 1 ] || return 1
    case "$_port" in ''|*[!0-9]*) return 1 ;; esac
    [ -r "$_file" ] || return 1
    _hex="$(printf '%04X' "$_port" 2>/dev/null)"
    _inos="$(awk -v p="$_hex" -v t="$_tcp" 'NR > 1 {
        n = split($2, a, ":");
        if (toupper(a[n]) == p && (t != "1" || $4 == "0A") && $10 != "0") print $10
    }' "$_file" 2>/dev/null)"
    [ -n "$_inos" ] || return 1
    # Could not read the daemon's fd table (should not happen as root): the port is bound
    # and the daemon is alive, which is the pre-1.0.103 level of checking.
    [ -n "$(echo "$SOCK_INODES" | tr -d ' ')" ] || return 0
    for _i in $_inos; do
        case "$SOCK_INODES" in *" $_i "*) return 0 ;; esac
    done
    return 1
}

# ---------------------------------------------------------------------------
# Android Private DNS mode (cached 20 s; read with `cmd settings`, fallback `settings`).
# Prints: off | opportunistic | hostname | unknown
# ---------------------------------------------------------------------------
private_dns_mode() {
    # Device test 2026-12-12 (v1.0.103-canary.1): settings_global.xml mtime is written lazily, so an
    # mtime-keyed cache kept a stale mode for minutes (853 reject not re-applied after strict -> automatic,
    # and could keep rejecting 853 after automatic -> strict). Cache by time only (20 s) and prefer
    # `cmd settings` (binder, no JVM, ~10 ms).
    _now="$(date +%s 2>/dev/null)"
    case "$_now" in ''|*[!0-9]*) _now="" ;; esac
    if [ -n "$_now" ] && [ -r "$PDNS_CACHE" ]; then
        read -r _cmt _cmode _cat < "$PDNS_CACHE" 2>/dev/null
        case "$_cat" in ''|*[!0-9]*) _cat="" ;; esac
        if [ -n "$_cmode" ] && [ -n "$_cat" ] && [ "$((_now - _cat))" -lt "${PDNS_CACHE_SECS:-20}" ] && [ "$((_now - _cat))" -ge 0 ]; then
            echo "$_cmode"
            return 0
        fi
    fi
    _raw=""
    if command -v cmd >/dev/null 2>&1; then
        if command -v timeout >/dev/null 2>&1; then
            _raw="$(timeout 5 cmd settings get global private_dns_mode 2>/dev/null)"
        else
            _raw="$(cmd settings get global private_dns_mode 2>/dev/null)"
        fi
    fi
    if [ -z "$_raw" ] && command -v settings >/dev/null 2>&1; then
        if command -v timeout >/dev/null 2>&1; then
            _raw="$(timeout 8 settings get global private_dns_mode 2>/dev/null)"
        else
            _raw="$(settings get global private_dns_mode 2>/dev/null)"
        fi
    fi
    _raw="$(echo "$_raw" | tr -d '\r\n ' | tr 'A-Z' 'a-z')"
    case "$_raw" in
        off|0) _mode="off" ;;
        # Numeric 0/1/2 (and "strict") are what older Android and adb guides write.
        hostname|strict|2) _mode="hostname" ;;
        # "null" = never set = Android's default (opportunistic since Android 9)
        opportunistic|null|1) _mode="opportunistic" ;;
        *) _mode="unknown" ;;
    esac
    if [ "$_mode" != "unknown" ] && [ -n "$_now" ]; then
        echo "t $_mode $_now" > "$PDNS_CACHE" 2>/dev/null
    fi
    echo "$_mode"
}

# ---------------------------------------------------------------------------
# Private DNS server addresses (the hostname set in Android Settings, e.g. one.one.one.one).
# Device test 2026-12-12 (v1.0.106-canary.2): even with the 853 reject removed within
# seconds of a switch to strict, Android's FIRST validation hit the reject and it waited
# ~30 s before retrying = no internet. Port 853 to the configured server is therefore never
# rejected. Opportunistic mode does DoT to the network's own resolvers, which stay blocked
# (so their DNS still falls back to port 53 -> IHateAds).
# Sets PDNS_SPEC, PDNS_IPS4, PDNS_IPS6.
# ---------------------------------------------------------------------------
PDNS_SPEC=""; PDNS_IPS4=""; PDNS_IPS6=""
private_dns_server_ips() {
    PDNS_SPEC=""; PDNS_IPS4=""; PDNS_IPS6=""
    _s=""
    if command -v cmd >/dev/null 2>&1; then
        if command -v timeout >/dev/null 2>&1; then
            _s="$(timeout 5 cmd settings get global private_dns_specifier 2>/dev/null)"
        else
            _s="$(cmd settings get global private_dns_specifier 2>/dev/null)"
        fi
    fi
    _s="$(echo "$_s" | tr -d '\r\n ' | tr 'A-Z' 'a-z')"
    case "$_s" in ''|null) return 0 ;; esac
    case "$_s" in *[!a-z0-9.:-]*) return 0 ;; esac
    PDNS_SPEC="$_s"
    _all=""
    case "$_s" in
        one.one.one.one|1dot1dot1dot1.cloudflare-dns.com|cloudflare-dns.com)
            _all="1.1.1.1 1.0.0.1 2606:4700:4700::1111 2606:4700:4700::1001" ;;
        security.cloudflare-dns.com) _all="1.1.1.2 1.0.0.2 2606:4700:4700::1112 2606:4700:4700::1002" ;;
        family.cloudflare-dns.com) _all="1.1.1.3 1.0.0.3 2606:4700:4700::1113 2606:4700:4700::1003" ;;
        dns.google|dns.google.com) _all="8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844" ;;
        dns.quad9.net|dns9.quad9.net) _all="9.9.9.9 149.112.112.112 2620:fe::fe 2620:fe::9" ;;
        dns.adguard-dns.com|dns.adguard.com) _all="94.140.14.14 94.140.15.15 2a10:50c0::ad1:ff 2a10:50c0::ad2:ff" ;;
    esac
    # IP literal, or any other hostname: resolve it (bounded; DNS works in Off/Automatic mode,
    # which is the only time the 853 reject exists).
    case "$_s" in
        *[!0-9.]*) ;;
        *) _all="$_all $_s" ;;
    esac
    case "$_s" in *:*) _all="$_all $_s" ;; esac
    # Unknown hostname only (the table above covers the common servers without a lookup).
    # The result is cached on tmpfs (PDNS_IPS_CACHE) for 1 h, 10 min when nothing resolved, per
    # hostname: a `sync` runs every 2 min and on every network change, and a fresh lookup each time
    # meant two DNS queries and two ICMP echoes (radio wake-ups) plus up to 6 s under the lock.
    [ -n "$_all" ] || case "$_s" in
        *[a-z]*)
            _now="$(cut -d. -f1 /proc/uptime 2>/dev/null)"
            case "$_now" in ''|*[!0-9]*) _now="" ;; esac
            _c=""
            [ -r "$PDNS_IPS_CACHE" ] && read -r _c < "$PDNS_IPS_CACHE" 2>/dev/null
            # "<hostname> <uptime s> <ip>..."
            set -- $_c
            if [ -n "$_now" ] && [ "${1:-}" = "$_s" ] && case "${2:-}" in ''|*[!0-9]*) false ;; *) true ;; esac; then
                _cached_at="$2"
                shift 2
                _ttl=3600
                [ $# -eq 0 ] && _ttl=600
                if [ "$_now" -ge "$_cached_at" ] && [ $((_now - _cached_at)) -lt "$_ttl" ]; then
                    _all="$* "
                fi
            fi
            if [ -z "$_all" ] && command -v timeout >/dev/null 2>&1; then
                _r4="$(timeout 3 ping -c 1 -W 1 "$_s" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p')"
                _r6="$(timeout 3 ping6 -c 1 -W 1 "$_s" 2>/dev/null | sed -n '1s/^PING [^(]*(\([0-9a-fA-F:]*\)).*/\1/p')"
                _all="$_r4 $_r6 "
                if [ -n "$_now" ]; then
                    echo "$_s $_now $_r4 $_r6" > "$PDNS_IPS_CACHE.tmp" 2>/dev/null \
                        && mv -f "$PDNS_IPS_CACHE.tmp" "$PDNS_IPS_CACHE" 2>/dev/null
                    rm -f "$PDNS_IPS_CACHE.tmp" 2>/dev/null
                fi
            fi
            ;;
    esac
    for _ip in $_all; do
        case "$_ip" in
            *:*) case " $PDNS_IPS6 " in *" $_ip "*) ;; *) PDNS_IPS6="$PDNS_IPS6 $_ip" ;; esac ;;
            *.*.*.*) case " $PDNS_IPS4 " in *" $_ip "*) ;; *) PDNS_IPS4="$PDNS_IPS4 $_ip" ;; esac ;;
        esac
    done
}

# Decide what may be applied right now. Sets W_* (want) flags and DESIRED_SIG.
compute_desired() {
    collect_daemon_sockets
    W_DNS4_UDP=0; W_DNS4_TCP=0; W_DNS6_UDP=0; W_DNS6_TCP=0
    W_HTTP4=0; W_HTTP6=0; W_DOT=0; W_FW=0; W_QUIC=0; W_SNI4=0; W_SNI6=0
    DOT_TUNNEL_ONLY=0
    PDNS_MODE="n/a"
    SNI_GATE="n/a"

    # Trusted Wi-Fi: the parts the user chose stay off while the phone is on a saved network.
    TW_DNS=0; TW_HTTPS=0; TW_FW=0
    case "$TRUSTED_PAUSE" in *" dns "*) TW_DNS=1 ;; esac
    case "$TRUSTED_PAUSE" in *" https "*) TW_HTTPS=1 ;; esac
    case "$TRUSTED_PAUSE" in *" fw "*) TW_FW=1 ;; esac

    read_network_limits
    TARGET_UIDS=""
    if [ "$TW_HTTPS" -eq 0 ]; then
        [ "$HTTPS_MITM_ENABLED" = "true" ] && TARGET_UIDS="$HTTPS_UIDS"
        [ -n "$(echo "$SNI_PROXY_UIDS" | tr -d ' ')" ] && TARGET_UIDS="$TARGET_UIDS $SNI_PROXY_UIDS"
    fi
    TARGET_UIDS="$(echo "$TARGET_UIDS" | tr ' ' '\n' | grep -E '^[0-9]+$' | grep -v '^0$' | sort -u | tr '\n' ' ')"
    # An app the firewall blocks on the network in use is never sent to the HTTPS proxy: the
    # proxy's own connection would carry its traffic past the firewall.
    _fw_net="n/a"
    FW_BLOCKED_NOW=""
    if [ "$ENABLED" = "true" ] && [ -n "$FIREWALL_RULES" ] && [ "$TW_FW" -eq 0 ]; then
        _fw_net="$(get_active_net_type)"
        FW_BLOCKED_NOW="$(printf '%s\n' "$FIREWALL_RULES" | awk -v net="$_fw_net" '
            ($2 == "true" && $3 == "true") || ($2 == "true" && net == "wifi") || ($3 == "true" && net == "mobile") || (net == "unknown" && ($2 == "true" || $3 == "true")) { print $1 }' | tr '\n' ' ')"
        if [ -n "$(echo "$FW_BLOCKED_NOW" | tr -d ' ')" ]; then
            _fwb=" $(expand_uids_all_users "$FW_BLOCKED_NOW") "
            TARGET_UIDS="$(for _u in $TARGET_UIDS; do case "$_fwb" in *" $_u "*) ;; *) printf '%s ' "$_u" ;; esac; done)"
        fi
    fi

    if [ "$ENABLED" = "true" ]; then
        if [ "$TW_DNS" -eq 0 ]; then
            listener_up /proc/net/udp "$DNS_PORT" 0 && W_DNS4_UDP=1
            listener_up /proc/net/tcp "$DNS_PORT" 1 && W_DNS4_TCP=1
            listener_up /proc/net/udp6 "$DNS6_PORT" 0 && W_DNS6_UDP=1
            listener_up /proc/net/tcp6 "$DNS6_PORT" 1 && W_DNS6_TCP=1
        fi
        if [ -n "$(echo "$TARGET_UIDS" | tr -d ' ')" ]; then
            listener_up /proc/net/tcp "$HTTP_PORT" 1 && W_HTTP4=1
            [ "$W_HTTP4" -eq 1 ] && listener_up /proc/net/tcp6 "$HTTP_PORT" 1 && W_HTTP6=1
        fi
        # The 853 reject only makes sense while our port-53 interception is live, and
        # only when Android can fall back to port 53 (Private DNS off / Automatic).
        # Issue #35: in strict (hostname) mode the general reject stays off, but with
        # "Filter DNS inside other VPNs" on, tunnel-bound 853 is rejected tunnel-only
        # (DOT_TUNNEL_ONLY, see start_dot_block) instead of escaping the filter.
        if [ "$W_DNS4_UDP" -eq 1 ]; then
            PDNS_MODE="$(private_dns_mode)"
            case "$PDNS_MODE" in
                off|opportunistic) W_DOT=1 ;;
                hostname)
                    if [ "$FILTER_VPN_DNS" = "true" ]; then
                        W_DOT=1; DOT_TUNNEL_ONLY=1
                    fi
                    ;;
            esac
            [ "$W_DOT" -eq 1 ] && [ "$DOT_TUNNEL_ONLY" -eq 0 ] && private_dns_server_ips
        fi
    fi
    # SNI check (sni_block): only to a verified listener. While the IHateAds WireGuard tunnel
    # is up, the daemon's own HTTPS follows route_https and is marked as daemon traffic, so the
    # check only runs where that is the way the app's traffic goes anyway: exclude mode with
    # route_https on. Otherwise it pauses (apps keep their own route, fail open).
    if [ "$ENABLED" = "true" ] && [ "$SNI_BLOCK" = "true" ] && [ "$TW_HTTPS" -eq 0 ]; then
        SNI_GATE="ok"
        if ip link show dev "$WG_IF" >/dev/null 2>&1; then
            if [ "$PROXY_VPN_MODE" != "exclude" ] || [ "$PROXY_ROUTE_HTTPS" = "false" ]; then
                SNI_GATE="wg"
            fi
        fi
        if [ "$SNI_GATE" = "ok" ]; then
            listener_up /proc/net/tcp "$SNI_PORT" 1 && W_SNI4=1
            [ "$W_SNI4" -eq 1 ] && listener_up /proc/net/tcp6 "$SNI_PORT" 1 && W_SNI6=1
        fi
    fi
    # QUIC reject only while our DNS interception is live (it is part of keeping DNS filtered),
    # or while the SNI check is live (apps then fall back to TCP, which it can see).
    # Issue #35: also while "Filter DNS inside other VPNs" is on, so UDP 443 that would
    # leave through another VPN's tunnel is rejected (start_quic_block then rejects
    # tunnel-bound QUIC only, not QUIC on the normal network).
    [ "$BLOCK_DOH_BYPASS" = "true" ] && [ "$W_DNS4_UDP" -eq 1 ] && W_QUIC=1
    [ "$FILTER_VPN_DNS" = "true" ] && [ "$W_DNS4_UDP" -eq 1 ] && W_QUIC=1
    [ "$W_SNI4" -eq 1 ] && W_QUIC=1
    # The per-app firewall is a user block list, independent of the daemon's listeners.
    [ "$ENABLED" = "true" ] && [ -n "$FIREWALL_RULES$NET_RANGES" ] && [ "$TW_FW" -eq 0 ] && W_FW=1

    # WebUI / API gate: whenever the daemon runs (also with protection paused), unless opted out.
    W_API=0
    API_ALLOW_UIDS=""
    if [ "$DAEMON_ALIVE" -eq 1 ] && [ ! -e "$API_OPEN_FLAG" ]; then
        W_API=1
        API_ALLOW_UIDS="$(printf '%s\n' $(api_trusted_uids) $(api_grant_uids) | grep -E '^[0-9]+$' | sort -un | tr '\n' ' ')"
    fi

    # Every config value start_rules turns into a rule, hashed. The config file's mtime is not
    # part of the signature any more: a save that changes nothing the rules use (list updates,
    # stats, UI settings) no longer forces a full rebuild on the next sync.
    _cfgv="$(printf '%s|' "$DNS_PORT" "$DNS6_PORT" "$HTTP_PORT" "$SNI_PORT" "$TARGET_UIDS" \
        "$EXCLUDED_UIDS" "$DNS_DIRECT_UIDS" "$GAMING_UIDS" "$QUIC_OK_UIDS" "$EXTRA_PORTS" \
        "$NEVER_RANGES" "$FIREWALL_RULES" "$SNI_FW_UIDS" "$SNI_BLOCK" "$PROXY_ROUTE_HTTPS" \
        "$PROXY_VPN_MODE" "$BLOCK_DOH_BYPASS$NET_PEERS$NET_RANGES" "$FILTER_VPN_DNS" "$VPN_DNS_UIDS" | cksum)"
    _cfgv="${_cfgv%% *}"
    DESIRED_SIG="e=${ENABLED} tw=${TW_DNS}${TW_HTTPS}${TW_FW} d4u=${W_DNS4_UDP} d4t=${W_DNS4_TCP} d6u=${W_DNS6_UDP} d6t=${W_DNS6_TCP} h4=${W_HTTP4} h6=${W_HTTP6} dot=${W_DOT} doh3=v1 vdns=${FILTER_VPN_DNS} quic=${W_QUIC} sni=${W_SNI4}${W_SNI6} snig=${SNI_GATE} fw=${W_FW} fwnet=${_fw_net} cfgv=${_cfgv} ca=${CA_TRUST} cap=${CA_PRESENT:-n/a} mitm=${HTTPS_MITM_ENABLED} pdns=${PDNS_MODE} spec=${PDNS_SPEC} users=$(list_user_ids | tr '\n' ',') api=${W_API}:${API_PORT}:$(echo "$API_ALLOW_UIDS" | tr ' ' ',')"
}

start_input_guard_v6() {
    has_ip6_filter || return 0
    prep_chain ipt6 filter "$DNS6IN_CHAIN" INPUT
    # TPROXY'd and REDIRECTed DNS is delivered through lo, so it still reaches the daemon.
    ipt6 -t filter -A "$DNS6IN_CHAIN" -i lo -j RETURN
    ipt6 -t filter -A "$DNS6IN_CHAIN" -p udp --dport "$DNS6_PORT" -j DROP
    ipt6 -t filter -A "$DNS6IN_CHAIN" -p tcp --dport "$DNS6_PORT" -j DROP
    ensure_jump ipt6 filter INPUT "$DNS6IN_CHAIN" 1
}

add_vpn_returns() {
    cmd="$1"; table="$2"; chain="$3"
    for ifc in $VPN_IFACES; do
        $cmd -t "$table" -A "$chain" -o "$ifc" -j RETURN
    done
}

# VPN RETURNs of the DNS chains (port-53 redirect, IPv6 TPROXY marking, DoT / DoH3 reject).
# With "Filter DNS inside other VPNs" on (issue #34, default off) they are left out, so lookups
# that would leave through another VPN's tunnel go to ihateadsd like every other lookup. Loops
# stay impossible: loopback, the daemon's GID and the Bypass / DNS-direct RETURNs still come
# first, and a VPN app's own (protected) sockets never use its tunnel. The DoT reject still
# only exists in Private DNS Off / Automatic mode, so DNS over the tunnel falls back to port 53.
# Fail open as before: no verified listener = no redirect.
add_dns_vpn_returns() {
    [ "$FILTER_VPN_DNS" = "true" ] && return 0
    add_vpn_returns "$@"
}

# start_dns_v4 <udp 0|1> <tcp 0|1>
start_dns_v4() {
    if [ "$1" -ne 1 ] && [ "$2" -ne 1 ]; then
        cleanup_chain ipt4 nat "$DNS_CHAIN" OUTPUT
        return 0
    fi
    prep_chain ipt4 nat "$DNS_CHAIN" OUTPUT
    IPT_ADD_ERR=0

    # Bypass loopback to prevent redirect loops
    ipt4 -t nat -A "$DNS_CHAIN" -o lo -j RETURN
    ipt4 -t nat -A "$DNS_CHAIN" -d 127.0.0.0/8 -j RETURN
    add_dns_vpn_returns ipt4 nat "$DNS_CHAIN"

    # Bypass ihateadsd daemon GID (19999) so netd (UID 0 / GID 0) IS intercepted
    ipt4 -t nat -A "$DNS_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_dns_direct_returns ipt4 nat "$DNS_CHAIN"
    add_vpn_app_dns_returns ipt4 nat "$DNS_CHAIN"

    # Redirect UDP & TCP DNS (port 53) to ihateadsd IPv4 DNS port, per verified listener
    if ! redirect_guard "IPv4 DNS"; then
        cleanup_chain ipt4 nat "$DNS_CHAIN" OUTPUT
        # Expect the (absent) hook so the next `sync` sees it missing and rebuilds.
        EXPECTED_HOOKS="${EXPECTED_HOOKS}ipt4:nat:OUTPUT:${DNS_CHAIN} "
        return 0
    fi
    [ "$1" -eq 1 ] && ipt4 -t nat -A "$DNS_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    [ "$2" -eq 1 ] && ipt4 -t nat -A "$DNS_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"

    ensure_jump ipt4 nat OUTPUT "$DNS_CHAIN" 1
}

# start_dns_v6 <udp 0|1> <tcp 0|1>
start_dns_v6() {
    if ! command -v ip6tables >/dev/null 2>&1; then
        return 0
    fi
    if [ "$1" -ne 1 ] && [ "$2" -ne 1 ]; then
        # Stop marking first, then remove the TPROXY delivery path.
        cleanup_chain ipt6 nat "$DNS_CHAIN" OUTPUT
        cleanup_chain ipt6 mangle "$DNS6M_CHAIN" OUTPUT
        cleanup_chain ipt6 mangle "$DNS6T_CHAIN" PREROUTING
        cleanup_tproxy_route
        [ "$ENABLED" = "true" ] && echo "[ihateads-iptables] IPv6 DNS listener not verified on :${DNS6_PORT}; IPv6 DNS left untouched (fail open)." >&2
        return 0
    fi
    if has_ip6_nat; then
        cleanup_chain ipt6 mangle "$DNS6M_CHAIN" OUTPUT
        cleanup_chain ipt6 mangle "$DNS6T_CHAIN" PREROUTING
        cleanup_tproxy_route

        prep_chain ipt6 nat "$DNS_CHAIN" OUTPUT
        IPT_ADD_ERR=0

        # Bypass loopback
        ipt6 -t nat -A "$DNS_CHAIN" -o lo -j RETURN
        ipt6 -t nat -A "$DNS_CHAIN" -d ::1/128 -j RETURN
        add_dns_vpn_returns ipt6 nat "$DNS_CHAIN"

        # Bypass ihateadsd daemon GID (19999)
        ipt6 -t nat -A "$DNS_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_dns_direct_returns ipt6 nat "$DNS_CHAIN"
        add_vpn_app_dns_returns ipt6 nat "$DNS_CHAIN"

        # Redirect UDP & TCP DNS (port 53) to ihateadsd IPv6 DNS port
        if ! redirect_guard "IPv6 DNS"; then
            cleanup_chain ipt6 nat "$DNS_CHAIN" OUTPUT
            EXPECTED_HOOKS="${EXPECTED_HOOKS}ipt6:nat:OUTPUT:${DNS_CHAIN} "
            return 0
        fi
        [ "$1" -eq 1 ] && ipt6 -t nat -A "$DNS_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports "$DNS6_PORT"
        [ "$2" -eq 1 ] && ipt6 -t nat -A "$DNS_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS6_PORT"

        ensure_jump ipt6 nat OUTPUT "$DNS_CHAIN" 1
    elif has_ip6_mangle; then
        # Kernel lacks ip6table_nat: use ip6tables -t mangle + TPROXY + policy routing
        # so IPv6-only carrier DNS (e.g. 5G) is transparently intercepted by ihateadsd:[::]:15355.
        # Order matters (make-before-break): stop marking while the delivery path is
        # rebuilt, so a marked packet never reaches lo without a TPROXY rule (= silent drop).
        cleanup_chain ipt6 nat "$DNS_CHAIN" OUTPUT
        prep_chain ipt6 mangle "$DNS6M_CHAIN" OUTPUT

        # 1. Policy routing for marked packets (add only when missing)
        if command -v ip >/dev/null 2>&1; then
            n="$(ip -6 rule show 2>/dev/null | grep -c "^${TPROXY_PREF}:")"
            case "$n" in ''|*[!0-9]*) n=0 ;; esac
            if [ "$n" -ne 1 ] || ! ip -6 rule show 2>/dev/null | grep "^${TPROXY_PREF}:" | grep -q "fwmark ${TPROXY_MARK} lookup ${TPROXY_TABLE}"; then
                while ip -6 rule del pref "$TPROXY_PREF" 2>/dev/null; do :; done
                ip -6 rule add fwmark "$TPROXY_MARK" lookup "$TPROXY_TABLE" pref "$TPROXY_PREF"
            fi
            ip -6 route replace local ::/0 dev lo table "$TPROXY_TABLE"
        fi

        # 2. TPROXY delivery
        prep_chain ipt6 mangle "$DNS6T_CHAIN" PREROUTING
        [ "$1" -eq 1 ] && ipt6 -t mangle -A "$DNS6T_CHAIN" -p udp --dport 53 -m mark --mark "$TPROXY_MARK" \
            -j TPROXY --on-port "$DNS6_PORT" --tproxy-mark "$TPROXY_MARK"
        [ "$2" -eq 1 ] && ipt6 -t mangle -A "$DNS6T_CHAIN" -p tcp --dport 53 -m mark --mark "$TPROXY_MARK" \
            -j TPROXY --on-port "$DNS6_PORT" --tproxy-mark "$TPROXY_MARK"
        ensure_jump ipt6 mangle PREROUTING "$DNS6T_CHAIN" 1

        # 3. Marking (only for the protocols whose listener is verified)
        IPT_ADD_ERR=0
        ipt6 -t mangle -A "$DNS6M_CHAIN" -o lo -j RETURN
        ipt6 -t mangle -A "$DNS6M_CHAIN" -d ::1/128 -j RETURN
        add_dns_vpn_returns ipt6 mangle "$DNS6M_CHAIN"
        ipt6 -t mangle -A "$DNS6M_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_dns_direct_returns ipt6 mangle "$DNS6M_CHAIN"
        add_vpn_app_dns_returns ipt6 mangle "$DNS6M_CHAIN"
        if ! redirect_guard "IPv6 DNS (TPROXY)"; then
            cleanup_chain ipt6 mangle "$DNS6M_CHAIN" OUTPUT
            EXPECTED_HOOKS="${EXPECTED_HOOKS}ipt6:mangle:OUTPUT:${DNS6M_CHAIN} "
            return 0
        fi
        [ "$1" -eq 1 ] && ipt6 -t mangle -A "$DNS6M_CHAIN" -p udp --dport 53 -j MARK --set-mark "$TPROXY_MARK"
        # TCP 53 too: ihateadsd binds its TCP IPv6 listener with IPV6_TRANSPARENT, so TPROXY TCP works
        [ "$2" -eq 1 ] && ipt6 -t mangle -A "$DNS6M_CHAIN" -p tcp --dport 53 -j MARK --set-mark "$TPROXY_MARK"
        ensure_jump ipt6 mangle OUTPUT "$DNS6M_CHAIN" 1
    else
        echo "[ihateads-iptables] WARNING: kernel has neither ip6table_nat nor ip6table_mangle; IPv6 (5G) DNS traffic will NOT be filtered." >&2
    fi
}

# Opt-in QUIC / DoH3 reject for app UIDs (block_doh_bypass, review module #6b). Apps and
# browsers fall back to TCP 443 at once (ICMP port unreachable). root / netd / system UIDs
# (< 10000) are never touched, so Android Private DNS keeps working in every mode.
# Issue #35: with "Filter DNS inside other VPNs" on, the tunnel RETURNs are left out too,
# so QUIC that would leave through another VPN's tunnel is rejected and falls back to TCP
# inside the tunnel (TCP then stays on the tunnel route; nothing exits the tunnel).
start_quic_block() {
    if [ "$1" -ne 1 ]; then
        cleanup_chain ipt4 filter "$QUIC_CHAIN" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$QUIC_CHAIN" OUTPUT
        return 0
    fi
    for _q in ipt4 ipt6; do
        if [ "$_q" = ipt6 ]; then
            has_ip6_filter || continue
        fi
        prep_chain "$_q" filter "$QUIC_CHAIN" OUTPUT
        $_q -t filter -A "$QUIC_CHAIN" -o lo -j RETURN
        [ "$FILTER_VPN_DNS" = "true" ] || add_vpn_returns "$_q" filter "$QUIC_CHAIN"
        $_q -t filter -A "$QUIC_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns "$_q" filter "$QUIC_CHAIN"
        add_gaming_returns "$_q" filter "$QUIC_CHAIN"
        add_never_returns "$_q" filter "$QUIC_CHAIN"
        add_quic_ok_returns "$_q" filter "$QUIC_CHAIN"
        if [ "$BLOCK_DOH_BYPASS" != "true" ]; then
            # Here only for the SNI check: skip exactly what it skips (LAN, DNS-direct,
            # firewalled apps, other users' system UIDs).
            if [ "$_q" = ipt4 ]; then
                for net in $LAN_V4; do $_q -t filter -A "$QUIC_CHAIN" -d "$net" -j RETURN; done
            else
                for net in $LAN_V6; do $_q -t filter -A "$QUIC_CHAIN" -d "$net" -j RETURN; done
            fi
            add_sni_exempt_returns "$_q" filter "$QUIC_CHAIN"
        fi
        if [ "$BLOCK_DOH_BYPASS" = "true" ] || [ "$W_SNI4" -eq 1 ]; then
            $_q -t filter -A "$QUIC_CHAIN" -p udp --dport 443 -m owner --uid-owner 10000-2147483646 -j REJECT
        elif [ "$FILTER_VPN_DNS" = "true" ]; then
            # Chain built only for "Filter DNS inside other VPNs": reject QUIC only on
            # tunnel interfaces; QUIC on the normal network stays untouched.
            for ifc in $VPN_IFACES; do
                $_q -t filter -A "$QUIC_CHAIN" -o "$ifc" -p udp --dport 443 -m owner --uid-owner 10000-2147483646 -j REJECT
            done
        fi
        ensure_jump "$_q" filter OUTPUT "$QUIC_CHAIN" 1
    done
}

# Block TCP & UDP port 853 (DoT / DoQ) and UDP 443 to the DoH3 providers so Android
# opportunistic Private DNS falls back cleanly to port 53 -> ihateadsd DoH/DoT upstream.
# NEVER applied in strict (hostname) mode: there Android has no fallback, and a reject
# means "Private DNS server cannot be accessed" = no DNS for the whole phone.
# Issue #35 exception: with "Filter DNS inside other VPNs" on, strict mode still gets a
# tunnel-only chain (dot_tunnel_chain): port 853 that would leave through another VPN's
# tunnel interface is rejected, everything else (including the phone's own strict
# Private DNS on the normal network) stays untouched.
dot_tunnel_chain() {
    _cmd="$1"; _loop="$2"
    prep_chain "$_cmd" filter "$DOT_CHAIN" OUTPUT
    $_cmd -t filter -A "$DOT_CHAIN" -o lo -j RETURN
    $_cmd -t filter -A "$DOT_CHAIN" -d "$_loop" -j RETURN
    $_cmd -t filter -A "$DOT_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns "$_cmd" filter "$DOT_CHAIN"
    add_dns_direct_returns "$_cmd" filter "$DOT_CHAIN"
    for ifc in $VPN_IFACES; do
        $_cmd -t filter -A "$DOT_CHAIN" -o "$ifc" -p tcp --dport 853 -j REJECT --reject-with tcp-reset
        $_cmd -t filter -A "$DOT_CHAIN" -o "$ifc" -p udp --dport 853 -j REJECT
    done
    ensure_jump "$_cmd" filter OUTPUT "$DOT_CHAIN" 1
}

start_dot_block() {
    if [ "$1" -ne 1 ]; then
        cleanup_chain ipt4 filter "$DOT_CHAIN" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$DOT_CHAIN" OUTPUT
        return 0
    fi
    if [ "$DOT_TUNNEL_ONLY" -eq 1 ]; then
        dot_tunnel_chain ipt4 "127.0.0.0/8"
        if has_ip6_filter; then
            dot_tunnel_chain ipt6 "::1/128"
        fi
        return 0
    fi
    # IPv4 filter
    prep_chain ipt4 filter "$DOT_CHAIN" OUTPUT
    ipt4 -t filter -A "$DOT_CHAIN" -o lo -j RETURN
    ipt4 -t filter -A "$DOT_CHAIN" -d 127.0.0.0/8 -j RETURN
    add_dns_vpn_returns ipt4 filter "$DOT_CHAIN"
    ipt4 -t filter -A "$DOT_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns ipt4 filter "$DOT_CHAIN"
    add_dns_direct_returns ipt4 filter "$DOT_CHAIN"
    for _ip in $DOH3_PROVIDERS_V4; do
        ipt4 -t filter -A "$DOT_CHAIN" -p udp --dport 443 -d "$_ip" -j REJECT
    done
    for _ip in $PDNS_IPS4; do
        ipt4 -t filter -A "$DOT_CHAIN" -d "$_ip" -j RETURN
    done
    ipt4 -t filter -A "$DOT_CHAIN" -p tcp --dport 853 -j REJECT --reject-with tcp-reset
    ipt4 -t filter -A "$DOT_CHAIN" -p udp --dport 853 -j REJECT
    ensure_jump ipt4 filter OUTPUT "$DOT_CHAIN" 1

    # IPv6 filter
    if has_ip6_filter; then
        prep_chain ipt6 filter "$DOT_CHAIN" OUTPUT
        ipt6 -t filter -A "$DOT_CHAIN" -o lo -j RETURN
        ipt6 -t filter -A "$DOT_CHAIN" -d ::1/128 -j RETURN
        add_dns_vpn_returns ipt6 filter "$DOT_CHAIN"
        ipt6 -t filter -A "$DOT_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns ipt6 filter "$DOT_CHAIN"
        add_dns_direct_returns ipt6 filter "$DOT_CHAIN"
        for _ip in $DOH3_PROVIDERS_V6; do
            ipt6 -t filter -A "$DOT_CHAIN" -p udp --dport 443 -d "$_ip" -j REJECT
        done
        for _ip in $PDNS_IPS6; do
            ipt6 -t filter -A "$DOT_CHAIN" -d "$_ip" -j RETURN
        done
        ipt6 -t filter -A "$DOT_CHAIN" -p tcp --dport 853 -j REJECT --reject-with tcp-reset
        ipt6 -t filter -A "$DOT_CHAIN" -p udp --dport 853 -j REJECT
        ensure_jump ipt6 filter OUTPUT "$DOT_CHAIN" 1
    fi
}

# start_http_mitm <v4 listener 0|1> <v6 listener 0|1>
start_http_mitm() {
    if [ "$1" -ne 1 ] || [ -z "$(echo "$TARGET_UIDS" | tr -d ' ')" ]; then
        # No verified proxy listener (CA init failed, bind failed, proxy restarting) or no
        # target apps: never redirect browsers to a closed port.
        cleanup_chain ipt4 nat "$HTTP_CHAIN" OUTPUT
        cleanup_chain ipt4 filter "$HTTP_CHAIN" OUTPUT
        if command -v ip6tables >/dev/null 2>&1; then
            cleanup_chain ipt6 nat "$HTTP_CHAIN" OUTPUT
            cleanup_chain ipt6 filter "$HTTP_CHAIN" OUTPUT
        fi
        if [ "$ENABLED" = "true" ] && [ -n "$(echo "$TARGET_UIDS" | tr -d ' ')" ]; then
            echo "[ihateads-iptables] HTTPS proxy listener not verified on :${HTTP_PORT}; browser traffic left untouched (fail open)." >&2
        fi
        return 0
    fi

    # --- IPv4 HTTP/HTTPS TCP redirect (nat table) ---
    prep_chain ipt4 nat "$HTTP_CHAIN" OUTPUT
    ipt4 -t nat -A "$HTTP_CHAIN" -o lo -j RETURN
    ipt4 -t nat -A "$HTTP_CHAIN" -d 127.0.0.0/8 -j RETURN
    for net in $LAN_V4; do ipt4 -t nat -A "$HTTP_CHAIN" -d "$net" -j RETURN; done
    add_never_returns ipt4 nat "$HTTP_CHAIN"
    ipt4 -t nat -A "$HTTP_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns ipt4 nat "$HTTP_CHAIN"
    add_gaming_returns ipt4 nat "$HTTP_CHAIN"

    # --- IPv4 QUIC UDP/443 reject (filter table) ---
    prep_chain ipt4 filter "$HTTP_CHAIN" OUTPUT
    ipt4 -t filter -A "$HTTP_CHAIN" -o lo -j RETURN
    ipt4 -t filter -A "$HTTP_CHAIN" -d 127.0.0.0/8 -j RETURN
    for net in $LAN_V4; do ipt4 -t filter -A "$HTTP_CHAIN" -d "$net" -j RETURN; done
    add_never_returns ipt4 filter "$HTTP_CHAIN"
    ipt4 -t filter -A "$HTTP_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns ipt4 filter "$HTTP_CHAIN"
    add_gaming_returns ipt4 filter "$HTTP_CHAIN"
    add_quic_ok_returns ipt4 filter "$HTTP_CHAIN"

    for uid in $TARGET_UIDS; do
        case "$uid" in
            ''|*[!0-9]*) continue ;;
        esac
        [ "$uid" = "0" ] && continue
        ipt4 -t nat -A "$HTTP_CHAIN" -p tcp --dport 80 -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
        ipt4 -t nat -A "$HTTP_CHAIN" -p tcp --dport 443 -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
        for _p in $EXTRA_PORTS; do
            ipt4 -t nat -A "$HTTP_CHAIN" -p tcp --dport "$_p" -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
        done
        ipt4 -t filter -A "$HTTP_CHAIN" -p udp --dport 443 -m owner --uid-owner "$uid" -j REJECT
    done

    ensure_jump ipt4 nat OUTPUT "$HTTP_CHAIN" 2
    ensure_jump ipt4 filter OUTPUT "$HTTP_CHAIN" 1

    # --- IPv6 HTTP/HTTPS TCP redirect (nat table), only to a verified [::1] listener ---
    IP6_REDIRECT=0
    if [ "$2" -eq 1 ] && has_ip6_nat; then
        IP6_REDIRECT=1
        prep_chain ipt6 nat "$HTTP_CHAIN" OUTPUT
        ipt6 -t nat -A "$HTTP_CHAIN" -o lo -j RETURN
        ipt6 -t nat -A "$HTTP_CHAIN" -d ::1/128 -j RETURN
        for net in $LAN_V6; do ipt6 -t nat -A "$HTTP_CHAIN" -d "$net" -j RETURN; done
        add_never_returns ipt6 nat "$HTTP_CHAIN"
        ipt6 -t nat -A "$HTTP_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns ipt6 nat "$HTTP_CHAIN"
        add_gaming_returns ipt6 nat "$HTTP_CHAIN"
        for uid in $TARGET_UIDS; do
            case "$uid" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$uid" = "0" ] && continue
            ipt6 -t nat -A "$HTTP_CHAIN" -p tcp --dport 80 -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
            ipt6 -t nat -A "$HTTP_CHAIN" -p tcp --dport 443 -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
            for _p in $EXTRA_PORTS; do
                ipt6 -t nat -A "$HTTP_CHAIN" -p tcp --dport "$_p" -m owner --uid-owner "$uid" -j REDIRECT --to-ports "$HTTP_PORT"
            done
        done
        ensure_jump ipt6 nat OUTPUT "$HTTP_CHAIN" 2
    elif command -v ip6tables >/dev/null 2>&1; then
        cleanup_chain ipt6 nat "$HTTP_CHAIN" OUTPUT
    fi

    # --- IPv6 QUIC UDP/443 reject (+ IPv6 TCP 80/443 Happy Eyeballs fallback to the
    # verified IPv4 proxy when IPv6 cannot be redirected: no ip6table_nat or no [::1] listener) ---
    if has_ip6_filter; then
        prep_chain ipt6 filter "$HTTP_CHAIN" OUTPUT
        ipt6 -t filter -A "$HTTP_CHAIN" -o lo -j RETURN
        ipt6 -t filter -A "$HTTP_CHAIN" -d ::1/128 -j RETURN
        for net in $LAN_V6; do ipt6 -t filter -A "$HTTP_CHAIN" -d "$net" -j RETURN; done
        add_never_returns ipt6 filter "$HTTP_CHAIN"
        ipt6 -t filter -A "$HTTP_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
        add_excluded_returns ipt6 filter "$HTTP_CHAIN"
        add_gaming_returns ipt6 filter "$HTTP_CHAIN"
        add_quic_ok_returns ipt6 filter "$HTTP_CHAIN"
        for uid in $TARGET_UIDS; do
            case "$uid" in
                ''|*[!0-9]*) continue ;;
            esac
            [ "$uid" = "0" ] && continue
            ipt6 -t filter -A "$HTTP_CHAIN" -p udp --dport 443 -m owner --uid-owner "$uid" -j REJECT
            if [ "$IP6_REDIRECT" -eq 0 ]; then
                ipt6 -t filter -A "$HTTP_CHAIN" -p tcp --dport 80 -m owner --uid-owner "$uid" -j REJECT --reject-with tcp-reset
                ipt6 -t filter -A "$HTTP_CHAIN" -p tcp --dport 443 -m owner --uid-owner "$uid" -j REJECT --reject-with tcp-reset
            fi
        done
        ensure_jump ipt6 filter OUTPUT "$HTTP_CHAIN" 1
    fi
}

# sni_chain <cmd> <loopback net> <LAN nets>: build the IHATEADS_SNI nat chain body.
sni_chain() {
    _sc="$1"
    prep_chain "$_sc" nat "$SNI_CHAIN" OUTPUT
    $_sc -t nat -A "$SNI_CHAIN" -o lo -j RETURN
    $_sc -t nat -A "$SNI_CHAIN" -d "$2" -j RETURN
    for net in $3; do $_sc -t nat -A "$SNI_CHAIN" -d "$net" -j RETURN; done
    add_never_returns $_sc nat "$SNI_CHAIN"
    add_vpn_returns "$_sc" nat "$SNI_CHAIN"
    $_sc -t nat -A "$SNI_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    add_excluded_returns "$_sc" nat "$SNI_CHAIN"
    add_gaming_returns "$_sc" nat "$SNI_CHAIN"
    add_sni_exempt_returns "$_sc" nat "$SNI_CHAIN"
    # Apps the HTTPS filter / SNI proxy rules handle keep their own redirect (IHATEADS_HTTP).
    if [ "$W_HTTP4" -eq 1 ]; then
        for uid in $TARGET_UIDS; do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            $_sc -t nat -A "$SNI_CHAIN" -m owner --uid-owner "$uid" -j RETURN
        done
    fi
    $_sc -t nat -A "$SNI_CHAIN" -p tcp --dport 443 -m owner --uid-owner 10000-2147483646 -j REDIRECT --to-ports "$SNI_PORT"
    $_sc -t nat -A "$SNI_CHAIN" -p tcp --dport 80 -m owner --uid-owner 10000-2147483646 -j REDIRECT --to-ports "$SNI_PORT"
}

# start_sni_block <v4 listener 0|1> <v6 listener 0|1>: opt-in SNI check (sni_block) for apps
# that are not HTTPS-filtered. Never root / system UIDs, the daemon (GID), loopback, LAN or
# VPN interfaces, the Bypass / Gaming / DNS-direct lists or firewalled apps. Only to a
# listener verified to be the running daemon's; otherwise app traffic is left untouched.
start_sni_block() {
    if [ "$1" -ne 1 ]; then
        cleanup_chain ipt4 nat "$SNI_CHAIN" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 nat "$SNI_CHAIN" OUTPUT
        if [ "$ENABLED" = "true" ] && [ "$SNI_BLOCK" = "true" ]; then
            if [ "$SNI_GATE" = "wg" ]; then
                echo "[ihateads-iptables] SNI check paused: WireGuard is in include mode or route_https is off, so the daemon's connections would not take the apps' way out." >&2
            else
                echo "[ihateads-iptables] SNI check listener not verified on :${SNI_PORT}; app traffic left untouched (fail open)." >&2
            fi
        fi
        return 0
    fi
    sni_chain ipt4 "127.0.0.0/8" "$LAN_V4"
    ensure_jump ipt4 nat OUTPUT "$SNI_CHAIN" 3
    # IPv6 only with ip6table_nat and a verified [::1] listener; otherwise IPv6 stays untouched.
    if [ "$2" -eq 1 ] && has_ip6_nat; then
        sni_chain ipt6 "::1/128" "$LAN_V6"
        ensure_jump ipt6 nat OUTPUT "$SNI_CHAIN" 3
    elif command -v ip6tables >/dev/null 2>&1; then
        cleanup_chain ipt6 nat "$SNI_CHAIN" OUTPUT
    fi
}

# Detect whether the active underlying internet interface is Wi-Fi or Mobile
# so IHATEADS_FW can also block wg_ihateads when WireGuard is active.
# wifi / mobile / unknown for an interface or table name (Android names a network's table
# after its interface). clat's "v4-" prefix is ignored (IPv6-only mobile / Wi-Fi with 464xlat).
net_type_of() {
    _n="${1#v4-}"
    case "$_n" in
        wlan*|swlan*) echo "wifi" ;;
        rmnet*|r_rmnet*|rev_rmnet*|ccmni*|seth_lte*|sipa_eth*) echo "mobile" ;;
        *) echo "unknown" ;;
    esac
}

get_active_net_type() {
    tbl="$(ip rule show 2>/dev/null | awk '/fwmark 0x0\/0xffff .*lookup / && $NF != "unreachable" && $NF != "local_network" && $NF != "198" { t=$NF } END { if (t != "") print t }')"
    _ty="unknown"
    [ -n "$tbl" ] && _ty="$(net_type_of "$tbl")"
    if [ "$_ty" = "unknown" ] && [ -n "$tbl" ]; then
        dev="$(ip route show table "$tbl" 2>/dev/null | awk '/^default /{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
        # IPv6-only network: no IPv4 default in its table.
        [ -n "$dev" ] || dev="$(ip -6 route show table "$tbl" 2>/dev/null | awk '/^default /{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
        [ -n "$dev" ] && _ty="$(net_type_of "$dev")"
    fi
    if [ "$_ty" = "unknown" ]; then
        dev="$(ip route show table all 2>/dev/null | awk '/^default via .* dev (v4-)?(wlan|swlan|rmnet|r_rmnet|ccmni|seth_lte|sipa_eth)/{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
        [ -n "$dev" ] && _ty="$(net_type_of "$dev")"
    fi
    echo "$_ty"
}

# Short-lived decisions from the optional traffic monitor. Heartbeats never enter the
# rule signature, only the normalized policy. Ignore stale plans and stopped daemons.
read_network_limits() {
    NET_PEERS=""
    NET_RANGES=""
    [ "$ENABLED" = true ] && [ "$TW_FW" = 0 ] && [ "$DAEMON_ALIVE" = 1 ] && [ -f "$NET_PLAN" ] || return 0
    _nl_now="$(now_epoch)"
    _nl_plan="$(awk -v now="$_nl_now" -v pids=" $_pids " '
        NR == 1 { if ($1 !~ /^[0-9]+$/ || !index(pids," " $1 " ") ||
                        $2 !~ /^[0-9]+$/ || $2 <= now || $2 > now + 121) exit
                  next }
        NR > 121 { exit }
        $1=="app" && $2 ~ /^1[0-9][0-9][0-9][0-9]$/ && ($3=="all" || $3=="mobile") {print $1, $2, $3}
        $1=="peer" && $2 ~ /^[A-Za-z0-9_-]+$/ && length($2)<=15 && length($3)==17 &&
            $3 ~ /^[a-f0-9:]+$/ && $4 ~ /^[0-9]+$/ && ($4==0 || ($4>=16 && $4<=100000)) {print $1, $2, $3, $4}
        $1=="region" && $2 ~ /^[a-f0-9:.]+\/[0-9]+$/ && length($2)<=48 {print $1, $2}
    ' "$NET_PLAN" 2>/dev/null)"
    [ -n "$_nl_plan" ] || return 0
    _nl_apps="$(printf '%s\n' "$_nl_plan" | awk '$1=="app" {print $2, ($3=="all"?"true":"false"), "true false"}')"
    if [ -n "$_nl_apps" ]; then
        FIREWALL_RULES="${FIREWALL_RULES:+$FIREWALL_RULES
}$_nl_apps"
        if [ "$SNI_BLOCK" = true ]; then
            SNI_FW_UIDS="$(expand_uids_all_users "$(printf '%s\n' "$FIREWALL_RULES" | awk '{print $1}' | tr '\n' ' ')")"
        fi
    fi
    NET_PEERS="$(printf '%s\n' "$_nl_plan" | awk '$1=="peer" {print $2,$3,$4}')"
    NET_RANGES="$(printf '%s\n' "$_nl_plan" | awk '$1=="region" {print $2}')"
}

# A client rule matches only traffic forwarded from a currently tethered interface
# and a selected hardware address. It can never apply to the phone's own connections.
network_peers() {
    if [ -z "$NET_PEERS" ]; then
        if [ -f "$NET_MARKER" ]; then
            cleanup_chain ipt4 filter IHATEADS_PEER FORWARD
            command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter IHATEADS_PEER FORWARD
            if ! ipt4 -t filter -S FORWARD | grep -q IHATEADS_PEER &&
               ! ipt6 -t filter -S FORWARD 2>/dev/null | grep -q IHATEADS_PEER; then
                rm -f "$NET_MARKER"
            fi
        fi
        return 0
    fi
    : > "$NET_MARKER" || return 0
    for _np_cmd in ipt4 ipt6; do
        if [ "$_np_cmd" = ipt6 ]; then has_ip6_filter || continue; fi
        prep_chain "$_np_cmd" filter IHATEADS_PEER FORWARD
        _np_index=0
        while IFS=' ' read -r _np_if _np_mac _np_kb; do
            [ -n "$_np_if" ] && [ -n "$_np_mac" ] || continue
            _np_index=$((_np_index + 1))
            if [ "$_np_kb" = 0 ]; then
                "$_np_cmd" -t filter -A IHATEADS_PEER -i "$_np_if" -m mac --mac-source "$_np_mac" -j DROP
            else
                "$_np_cmd" -t filter -A IHATEADS_PEER -i "$_np_if" -m mac --mac-source "$_np_mac" \
                    -m hashlimit --hashlimit-above "${_np_kb}kb/s" --hashlimit-mode srcip \
                    --hashlimit-name "iha${_np_cmd}${_np_index}" -j DROP
            fi
        done <<NET_ROWS
$NET_PEERS
NET_ROWS
        ensure_jump "$_np_cmd" filter FORWARD IHATEADS_PEER 1
    done
}

# Per-App Firewall (block Wi-Fi and/or Mobile data by UID in filter OUTPUT)
apply_fw_chain() {
    cmd="$1"
    lo_net="$2"
    active_net="$(get_active_net_type)"
    prep_chain $cmd filter "$FW_CHAIN" OUTPUT
    $cmd -t filter -A "$FW_CHAIN" -o lo -j RETURN
    $cmd -t filter -A "$FW_CHAIN" -d "$lo_net" -j RETURN
    $cmd -t filter -A "$FW_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN

    printf '%s\n' "$FIREWALL_RULES" | while IFS=' ' read -r cfg_uid bw bm bl; do
        case "$cfg_uid" in ''|*[!0-9]*) continue ;; esac
        [ "$cfg_uid" = "0" ] && continue
        # The same app in the work profile / clone / other users is blocked too (NET #9)
        for uid in $(expand_uids_all_users "$cfg_uid"); do
            if [ "$bw" = "true" ]; then
                for ifc in wlan+ v4-wlan+ p2p+; do
                    $cmd -t filter -A "$FW_CHAIN" -o "$ifc" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                    $cmd -t filter -A "$FW_CHAIN" -o "$ifc" -m owner --uid-owner "$uid" -j REJECT
                done
            fi
            if [ "$bm" = "true" ]; then
                # v4-rmnet+/v4-ccmni+ = 464xlat (clat) on IPv6-only carriers; seth_lte+/sipa_eth+ = Unisoc; r_rmnet+ = rev rmnet
                for ifc in rmnet+ ccmni+ v4-rmnet+ v4-ccmni+ r_rmnet+ seth_lte+ sipa_eth+ v4-seth_lte+ v4-sipa_eth+; do
                    $cmd -t filter -A "$FW_CHAIN" -o "$ifc" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                    $cmd -t filter -A "$FW_CHAIN" -o "$ifc" -m owner --uid-owner "$uid" -j REJECT
                done
            fi
            if [ "$bl" = "true" ]; then
                # Local network (router admin, printers, casting, other devices). DNS to the
                # router keeps working so the app still resolves names.
                $cmd -t filter -A "$FW_CHAIN" -m owner --uid-owner "$uid" -p udp --dport 53 -j RETURN
                $cmd -t filter -A "$FW_CHAIN" -m owner --uid-owner "$uid" -p tcp --dport 53 -j RETURN
                if [ "$cmd" = "ipt6" ]; then _lans="fc00::/7 fe80::/10"; else _lans="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16"; fi
                for net in $_lans; do
                    $cmd -t filter -A "$FW_CHAIN" -d "$net" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                    $cmd -t filter -A "$FW_CHAIN" -d "$net" -m owner --uid-owner "$uid" -j REJECT
                done
            fi
            # Prevent bypassing Per-App Firewall over WireGuard (wg_ihateads)
            if { [ "$bw" = "true" ] && [ "$bm" = "true" ]; } || \
               { [ "$bw" = "true" ] && [ "$active_net" = "wifi" ]; } || \
               { [ "$bm" = "true" ] && [ "$active_net" = "mobile" ]; } || \
               { [ "$active_net" = "unknown" ] && { [ "$bw" = "true" ] || [ "$bm" = "true" ]; }; }; then
                $cmd -t filter -A "$FW_CHAIN" -o "$WG_IF" -m owner --uid-owner "$uid" -p tcp -j REJECT --reject-with tcp-reset
                $cmd -t filter -A "$FW_CHAIN" -o "$WG_IF" -m owner --uid-owner "$uid" -j REJECT
            fi
        done
    done

    for _nr in $NET_RANGES; do
        case "$cmd:$_nr" in
            ipt4:*:*|ipt6:*.*) continue ;;
        esac
        "$cmd" -t filter -A "$FW_CHAIN" -d "$_nr" -m owner --uid-owner 10000-19999 -j REJECT
    done
    ensure_jump "$cmd" filter OUTPUT "$FW_CHAIN" 1
}

start_firewall() {
    if [ "$1" -ne 1 ]; then
        cleanup_chain ipt4 filter "$FW_CHAIN" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$FW_CHAIN" OUTPUT
        return 0
    fi
    apply_fw_chain ipt4 "127.0.0.0/8"
    if has_ip6_filter; then
        apply_fw_chain ipt6 "::1/128"
    fi
}

# ---------------------------------------------------------------------------
# WebUI / API gate (issue #28)
# ---------------------------------------------------------------------------
# uid of <package> in user 0 from packages.list (empty when unknown).
package_uid() {
    [ -r "$PACKAGES_LIST" ] || return 0
    awk -v p="$1" '$1 == p && $2 ~ /^[0-9]+$/ { print $2; exit }' "$PACKAGES_LIST" 2>/dev/null
}

# Root-manager / WebUI host apps installed now, in every user.
api_trusted_uids() {
    [ -r "$PACKAGES_LIST" ] || return 0
    _atu="$(awk -v list=" $API_TRUSTED_PACKAGES " '$2 ~ /^[0-9]+$/ && index(list, " " $1 " ") { print $2 }' "$PACKAGES_LIST" 2>/dev/null | tr '\n' ' ')"
    expand_uids_all_users "$_atu"
}

now_epoch() {
    _ne="$(date +%s 2>/dev/null)"
    case "$_ne" in ''|*[!0-9]*) _ne=0 ;; esac
    echo "$_ne"
}

# UIDs with a grant that has not expired yet (sorted, unique, space separated).
api_grant_uids() {
    [ -r "$API_GRANTS_FILE" ] || return 0
    awk -v now="$(now_epoch)" '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $2 + 0 > now + 0 { print $1 }' \
        "$API_GRANTS_FILE" 2>/dev/null | sort -un | tr '\n' ' '
}

# api_grant_add <uid> [seconds]: let <uid> (and the same app in the other users) reach the
# API for a while (default 30 min, at most 2 h). Expired lines are dropped on the way.
api_grant_add() {
    _gu="$1"; _gs="${2:-1800}"
    case "$_gu" in ''|*[!0-9]*) echo "[ihateads-iptables] grant: not a uid: $_gu" >&2; return 1 ;; esac
    case "$_gs" in ''|*[!0-9]*) _gs=1800 ;; esac
    [ "$_gs" -gt 7200 ] && _gs=7200
    [ "$_gs" -lt 60 ] && _gs=60
    _now="$(now_epoch)"
    _exp=$((_now + _gs))
    {
        [ -r "$API_GRANTS_FILE" ] && awk -v now="$_now" '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $2 + 0 > now + 0' "$API_GRANTS_FILE" 2>/dev/null
        for _gx in $(expand_uids_all_users "$_gu"); do
            echo "$_gx $_exp"
        done
    } > "$API_GRANTS_FILE.tmp" 2>/dev/null && chmod 0600 "$API_GRANTS_FILE.tmp" 2>/dev/null \
        && mv -f "$API_GRANTS_FILE.tmp" "$API_GRANTS_FILE" 2>/dev/null
    echo "[ihateads-iptables] API access granted to uid $_gu for ${_gs}s."
}

# Package of the activity on screen (empty when it cannot be read).
foreground_package() {
    _top="$(dumpsys activity activities 2>/dev/null | awk '/^Display #/ { d = $2 } /topResumedActivity|mResumedActivity/ { if (d == "#0") { print; f = 1; exit } if (a == "") a = $0 } END { if (!f && a != "") print a }')"
    _fp="$(printf '%s' "$_top" | grep -o '[A-Za-z][A-Za-z0-9_.]*/[A-Za-z0-9_.$]*' | head -n 1)"
    echo "${_fp%%/*}"
}

# Gate chain for one family: <cmd> <family label>.
api_gate_chain() {
    _gc="$1"
    prep_chain $_gc filter "$API_CHAIN" OUTPUT
    IPT_ADD_ERR=0
    # Only loopback traffic is looked at, and connections the redirect rules sent to a listener
    # (DNS, HTTPS filtering, SNI check: conntrack DNAT) always pass.
    $_gc -t filter -A "$API_CHAIN" ! -o lo -j RETURN
    $_gc -t filter -A "$API_CHAIN" -m conntrack --ctstate DNAT -j RETURN
    $_gc -t filter -A "$API_CHAIN" -m owner --gid-owner "$BYPASS_GID" -j RETURN
    # root, system, shell and the other platform UIDs, in every user
    for _su in $(list_user_ids); do
        case "$_su" in ''|*[!0-9]*) continue ;; esac
        $_gc -t filter -A "$API_CHAIN" -m owner --uid-owner "$((_su * 100000))-$((_su * 100000 + 9999))" -j RETURN
    done
    for uid in $API_ALLOW_UIDS; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        $_gc -t filter -A "$API_CHAIN" -m owner --uid-owner "$uid" -j RETURN
    done
    # Same fail-open rule as the redirects: if an allow rule did not go in, the rejects are left
    # out (the ports stay reachable, as before) and the next sync retries.
    if ! redirect_guard "the local port gate ($2)"; then
        ensure_jump $_gc filter OUTPUT "$API_CHAIN" 1
        return 0
    fi
    # A direct connection to one of the daemon's ports gets what a closed port answers: a TCP
    # reset, or ICMP port unreachable for UDP.
    for _gp in $API_PORT $DNS_PORT $DNS6_PORT $HTTP_PORT $SNI_PORT; do
        case "$_gp" in ''|0|*[!0-9]*) continue ;; esac
        $_gc -t filter -A "$API_CHAIN" -p tcp --dport "$_gp" -j REJECT --reject-with tcp-reset
    done
    for _gp in $DNS_PORT $DNS6_PORT; do
        case "$_gp" in ''|0|*[!0-9]*) continue ;; esac
        $_gc -t filter -A "$API_CHAIN" -p udp --dport "$_gp" -j REJECT
    done
    ensure_jump $_gc filter OUTPUT "$API_CHAIN" 1
}

# start_api_gate <0|1>: the local port gate (issue #28). Apps cannot open the daemon's
# loopback ports (WebUI API, DNS, HTTPS filtering, SNI check) directly; only traffic the
# redirect rules send there, root / system and the allowed apps reach them.
start_api_gate() {
    if [ "$1" -ne 1 ]; then
        cleanup_chain ipt4 filter "$API_CHAIN" OUTPUT
        command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$API_CHAIN" OUTPUT
        return 0
    fi
    api_gate_chain ipt4 v4
    if has_ip6_filter; then
        api_gate_chain ipt6 v6
    fi
}

# Hotspot / 5G cellular tethering MSS clamping (fixes SIM-switch MTU PMTUD blackholes)
# and guarded TTL/HL normalization (prevents p0f TTL hop-count tunnel heuristic).
start_hotspot_mangle() {
    if [ "$1" -ne 1 ]; then
        cleanup_chain ipt4 mangle "$MSS_CHAIN" FORWARD
        cleanup_chain ipt4 mangle "$TTL_CHAIN" POSTROUTING
        if command -v ip6tables >/dev/null 2>&1; then
            cleanup_chain ipt6 mangle "$MSS_CHAIN" FORWARD
            cleanup_chain ipt6 mangle "$TTL_CHAIN" POSTROUTING
        fi
        return 0
    fi

    # IPv4 TCPMSS clamping on FORWARD
    prep_chain ipt4 mangle "$MSS_CHAIN" FORWARD
    if ipt4 -t mangle -A "$MSS_CHAIN" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1; then
        ensure_jump ipt4 mangle FORWARD "$MSS_CHAIN" 1
    else
        cleanup_chain ipt4 mangle "$MSS_CHAIN" FORWARD
    fi

    # IPv6 TCPMSS clamping on FORWARD (Android tetherctrl_mangle_FORWARD leaves IPv6 empty)
    if has_ip6_mangle; then
        prep_chain ipt6 mangle "$MSS_CHAIN" FORWARD
        if ipt6 -t mangle -A "$MSS_CHAIN" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1; then
            ensure_jump ipt6 mangle FORWARD "$MSS_CHAIN" 1
        else
            cleanup_chain ipt6 mangle "$MSS_CHAIN" FORWARD
        fi
    fi

    # Guarded IPv4 TTL restoration on cellular egress (skips cleanly if kernel lacks xt_HL)
    if grep -qx "TTL" /proc/net/ip_tables_targets 2>/dev/null; then
        prep_chain ipt4 mangle "$TTL_CHAIN" POSTROUTING
        _ttl_ok=0
        for ifc in rmnet+ v4-rmnet+ ccmni+ v4-ccmni+; do
            if ipt4 -t mangle -A "$TTL_CHAIN" -o "$ifc" -m ttl --ttl-eq 63 -j TTL --ttl-set 64 >/dev/null 2>&1; then
                ipt4 -t mangle -A "$TTL_CHAIN" -o "$ifc" -m ttl --ttl-eq 127 -j TTL --ttl-set 128 >/dev/null 2>&1 || true
                _ttl_ok=1
            elif ipt4 -t mangle -A "$TTL_CHAIN" -o "$ifc" -j TTL --ttl-inc 1 >/dev/null 2>&1; then
                _ttl_ok=1
            fi
        done
        if [ "$_ttl_ok" -eq 1 ]; then
            ensure_jump ipt4 mangle POSTROUTING "$TTL_CHAIN" 1
        else
            cleanup_chain ipt4 mangle "$TTL_CHAIN" POSTROUTING
        fi
    else
        cleanup_chain ipt4 mangle "$TTL_CHAIN" POSTROUTING
    fi

    # Guarded IPv6 Hop-Limit restoration on cellular egress (skips cleanly if kernel lacks xt_HL)
    if has_ip6_mangle && grep -qx "HL" /proc/net/ip6_tables_targets 2>/dev/null; then
        prep_chain ipt6 mangle "$TTL_CHAIN" POSTROUTING
        _hl_ok=0
        for ifc in rmnet+ ccmni+; do
            if ipt6 -t mangle -A "$TTL_CHAIN" -o "$ifc" -m hl --hl-eq 63 -j HL --hl-set 64 >/dev/null 2>&1; then
                ipt6 -t mangle -A "$TTL_CHAIN" -o "$ifc" -m hl --hl-eq 127 -j HL --hl-set 128 >/dev/null 2>&1 || true
                _hl_ok=1
            elif ipt6 -t mangle -A "$TTL_CHAIN" -o "$ifc" -j HL --hl-inc 1 >/dev/null 2>&1; then
                _hl_ok=1
            fi
        done
        if [ "$_hl_ok" -eq 1 ]; then
            ensure_jump ipt6 mangle POSTROUTING "$TTL_CHAIN" 1
        else
            cleanup_chain ipt6 mangle "$TTL_CHAIN" POSTROUTING
        fi
    elif command -v ip6tables >/dev/null 2>&1; then
        cleanup_chain ipt6 mangle "$TTL_CHAIN" POSTROUTING
    fi
}

write_state() {
    {
        echo "SIG=\"$DESIRED_SIG\""
        echo "HOOKS=\"$EXPECTED_HOOKS\""
        echo "TPROXY_RULE=\"$NEED_TPROXY_RULE\""
    } > "$STATE_FILE.tmp" 2>/dev/null && mv -f "$STATE_FILE.tmp" "$STATE_FILE" 2>/dev/null
}

# grant_rules: after api_grant_add. When everything but the local port gate is already applied
# as wanted (the state's signature differs at most in its trailing "api=" part), only the gate
# chain is rebuilt and the state updated (its other hooks kept), instead of every chain. Any
# other difference falls back to the full start_rules.
grant_rules() {
    load_config
    compute_desired
    _gr_sig=""; HOOKS=""; TPROXY_RULE=0
    if [ -r "$STATE_FILE" ]; then
        _gr_sig="$(sed -n 's/^SIG="\(.*\)"$/\1/p' "$STATE_FILE" 2>/dev/null)"
        HOOKS="$(sed -n 's/^HOOKS="\(.*\)"$/\1/p' "$STATE_FILE" 2>/dev/null)"
        TPROXY_RULE="$(sed -n 's/^TPROXY_RULE="\(.*\)"$/\1/p' "$STATE_FILE" 2>/dev/null)"
    fi
    case "$_gr_sig" in *" api="*) ;; *) _gr_sig="" ;; esac
    if [ -z "$_gr_sig" ] || [ "${_gr_sig% api=*}" != "${DESIRED_SIG% api=*}" ]; then
        start_rules
        return
    fi
    EXPECTED_HOOKS=""
    start_api_gate "$W_API"
    _gr_keep=""
    for _gr_h in $HOOKS; do
        case "$_gr_h" in *":$API_CHAIN") continue ;; esac
        _gr_keep="$_gr_keep$_gr_h "
    done
    EXPECTED_HOOKS="$_gr_keep$EXPECTED_HOOKS"
    NEED_TPROXY_RULE="${TPROXY_RULE:-0}"
    write_state
    echo "[ihateads-iptables] Local port gate updated (${DESIRED_SIG##* })."
}

start_rules() {
    load_config
    compute_desired
    EXPECTED_HOOKS=""
    NEED_TPROXY_RULE=0

    # Leftovers of older versions
    command -v ip6tables >/dev/null 2>&1 && cleanup_chain ipt6 filter "$DNS6_BLK_LEGACY" OUTPUT
    ip -6 route del local ::/0 dev lo table 97 2>/dev/null || true

    # Always guard the IPv6 listener while the daemon runs, even with protection off.
    start_input_guard_v6

    # In-place, per feature. Order: remove/stop what is no longer wanted first, DNS
    # before DoT (853 is only rejected while port 53 is intercepted).
    [ "$W_DOT" -eq 1 ] || start_dot_block 0
    start_dns_v4 "$W_DNS4_UDP" "$W_DNS4_TCP"
    start_dns_v6 "$W_DNS6_UDP" "$W_DNS6_TCP"
    if [ "$W_DNS6_UDP" -eq 1 ] || [ "$W_DNS6_TCP" -eq 1 ]; then
        has_ip6_nat || { has_ip6_mangle && NEED_TPROXY_RULE=1; }
    fi
    [ "$W_DOT" -eq 1 ] && start_dot_block 1
    start_quic_block "$W_QUIC"
    start_http_mitm "$W_HTTP4" "$W_HTTP6"
    start_sni_block "$W_SNI4" "$W_SNI6"
    start_firewall "$W_FW"
    network_peers
    start_api_gate "$W_API"
    if [ "$ENABLED" = "true" ]; then
        start_hotspot_mangle 1
    else
        start_hotspot_mangle 0
    fi

    write_state

    if [ "$ENABLED" != "true" ]; then
        echo "[ihateads-iptables] Protection disabled in config.json; redirect rules cleared."
        return 0
    fi
    [ "$DAEMON_ALIVE" -eq 1 ] || echo "[ihateads-iptables] ihateadsd is not running; no redirects applied (fail open)." >&2
    if [ "$PDNS_MODE" = "hostname" ] && [ "$DOT_TUNNEL_ONLY" -eq 0 ]; then
        echo "[ihateads-iptables] Private DNS is in strict (hostname) mode: port 853 is NOT blocked. Android sends DNS straight to that server, so IHateAds DNS filtering is bypassed. Switch Private DNS to Automatic to filter." >&2
    elif [ "$PDNS_MODE" = "hostname" ]; then
        echo "[ihateads-iptables] Private DNS is in strict (hostname) mode: port 853 stays open on the normal network; only DNS that would leave through another VPN's tunnel is rejected there (Filter DNS inside other VPNs)." >&2
    elif [ "$PDNS_MODE" = "unknown" ]; then
        echo "[ihateads-iptables] Could not read the Private DNS mode; port 853 left open (fail open)." >&2
    fi
    echo "[ihateads-iptables] Rules applied (${DESIRED_SIG}, dns4=${DNS_PORT}, dns6=${DNS6_PORT}, http=${HTTP_PORT}, sni=${SNI_PORT}, mitm=${HTTPS_MITM_ENABLED}, ca_trust=${CA_TRUST}, bypass_gid=${BYPASS_GID})."
}

# Exit 0 when every recorded hook (and the IPv6 TPROXY ip rule) is present.
# Exit 1 when one is missing. Exit 4 when iptables could not answer (xtables lock).
check_hooks() {
    [ -r "$STATE_FILE" ] || return 1
    HOOKS=""; TPROXY_RULE=0
    # shellcheck disable=SC1090
    . "$STATE_FILE" 2>/dev/null || return 1
    for h in $HOOKS; do
        _cmd="${h%%:*}"; _r="${h#*:}"
        _table="${_r%%:*}"; _r="${_r#*:}"
        _hook="${_r%%:*}"; _chain="${_r#*:}"
        case "$_cmd" in ipt4|ipt6) ;; *) continue ;; esac
        $_cmd -t "$_table" -C "$_hook" -j "$_chain" >/dev/null 2>&1
        rc=$?
        [ "$rc" -eq 4 ] && return 4
        [ "$rc" -ne 0 ] && { echo "[ihateads-iptables] hook missing: $h" >&2; return 1; }
    done
    if [ "$TPROXY_RULE" = "1" ] && command -v ip >/dev/null 2>&1; then
        ip -6 rule show 2>/dev/null | grep "^${TPROXY_PREF}:" | grep -q "lookup ${TPROXY_TABLE}" \
            || { echo "[ihateads-iptables] ip -6 rule pref ${TPROXY_PREF} missing" >&2; return 1; }
    fi
    return 0
}

# Re-apply when what may be applied changed (listener up/down, Private DNS mode,
# config, users) or when a hook vanished. Exit: 0 nothing to do, 3 re-applied, 2 busy.
sync_rules() {
    load_config
    compute_desired
    SIG=""
    [ -r "$STATE_FILE" ] && SIG="$(sed -n 's/^SIG="\(.*\)"$/\1/p' "$STATE_FILE" 2>/dev/null)"
    if [ "$SIG" != "$DESIRED_SIG" ]; then
        echo "[ihateads-iptables] sync: state changed (${SIG:-none} -> ${DESIRED_SIG}); re-applying" >&2
        start_rules
        return 3
    fi
    check_hooks
    rc=$?
    [ "$rc" -eq 4 ] && return 2
    if [ "$rc" -ne 0 ]; then
        start_rules
        return 3
    fi
    return 0
}

show_status() {
    echo "=== IHateAds applied state ==="
    cat "$STATE_FILE" 2>/dev/null || echo "(none)"
    echo "=== IHateAds IPv4 NAT (${DNS_CHAIN}) ==="
    ipt4 -t nat -L "$DNS_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 FILTER (${DOT_CHAIN} DoT/DoQ 853 reject) ==="
    ipt4 -t filter -L "$DOT_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 FILTER (${QUIC_CHAIN} opt-in QUIC/DoH3 reject) ==="
    ipt4 -t filter -L "$QUIC_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 NAT (${SNI_CHAIN} opt-in SNI check) ==="
    ipt4 -t nat -L "$SNI_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 FILTER (${FW_CHAIN} Per-App Firewall) ==="
    ipt4 -t filter -L "$FW_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 FILTER (${API_CHAIN} local port gate) ==="
    ipt4 -t filter -L "$API_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 NAT (${HTTP_CHAIN}) ==="
    ipt4 -t nat -L "$HTTP_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    echo "=== IHateAds IPv4 FILTER (${HTTP_CHAIN} QUIC reject) ==="
    ipt4 -t filter -L "$HTTP_CHAIN" -n -v 2>/dev/null || echo "(inactive)"

    if command -v ip6tables >/dev/null 2>&1; then
        echo "=== IHateAds IPv6 NAT (${DNS_CHAIN}) ==="
        ipt6 -t nat -L "$DNS_CHAIN" -n -v 2>/dev/null || echo "(inactive / no ip6table_nat)"
        echo "=== IHateAds IPv6 MANGLE OUTPUT (${DNS6M_CHAIN} mark) ==="
        ipt6 -t mangle -L "$DNS6M_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 MANGLE PREROUTING (${DNS6T_CHAIN} TPROXY) ==="
        ipt6 -t mangle -L "$DNS6T_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 FILTER INPUT (${DNS6IN_CHAIN} non-lo DNS drop) ==="
        ipt6 -t filter -L "$DNS6IN_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 FILTER (${DOT_CHAIN} DoT/DoQ 853 reject) ==="
        ipt6 -t filter -L "$DOT_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 NAT (${SNI_CHAIN} opt-in SNI check) ==="
        ipt6 -t nat -L "$SNI_CHAIN" -n -v 2>/dev/null || echo "(inactive / no ip6table_nat)"
        echo "=== IHateAds IPv6 NAT (${HTTP_CHAIN}) ==="
        ipt6 -t nat -L "$HTTP_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
        echo "=== IHateAds IPv6 FILTER (${HTTP_CHAIN} QUIC reject) ==="
        ipt6 -t filter -L "$HTTP_CHAIN" -n -v 2>/dev/null || echo "(inactive)"
    fi
}

# Off-device tests source this file for its functions only.
if [ -n "${IHATEADS_IPT_LIB:-}" ]; then
    return 0 2>/dev/null || exit 0
fi

# 0 when <pid> is alive and still a shell running this script (not a reused pid).
lock_owner_alive() {
    kill -0 "$1" 2>/dev/null || return 1
    [ -r "/proc/$1/cmdline" ] || return 0
    pid_cmdline_has "$1" iptables
}

# lock_older_than <dir> <seconds>: 0 when <dir> was created more than <seconds> ago.
lock_older_than() {
    # Seconds since boot written by the owner (monotonic, counts sleep): a boot-time clock
    # correction (NITZ / NTP) can never make a live lock look stale.
    _lt_u="$(cat "$1.up" 2>/dev/null)"
    _lt_now="$(cut -d. -f1 /proc/uptime 2>/dev/null)"
    case "$_lt_u:$_lt_now" in
        [0-9]*:[0-9]*)
            case "$_lt_u$_lt_now" in *[!0-9]*) ;; *) [ $((_lt_now - _lt_u)) -gt "$2" ]; return $? ;; esac
            ;;
    esac
    _lt_m="$(stat -c %Y "$1" 2>/dev/null)"
    _lt_n="$(date +%s 2>/dev/null)"
    case "$_lt_m:$_lt_n" in
        :*|*:|*[!0-9:]*)
            # No stat / date: whole minutes only (find -mmin +N means more than N minutes).
            [ -n "$(find "$1" -maxdepth 0 -mmin +$(( $2 / 60 )) 2>/dev/null)" ]
            return $?
            ;;
    esac
    [ $((_lt_n - _lt_m)) -gt "$2" ]
}

# Serialize concurrent runs (watchdog, config reload, service.sh, daemon shutdown,
# uninstall). Without this, a stop interleaved with a start can leave a chain with no
# OUTPUT jump (filtering silently off) or a jump to a half-built chain.
LOCK_DIR="${RUN_DIR}/.ihateads_ipt.lock"
acquire_lock() {
    n=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        # Break a stale lock only when its owner (pid in $LOCK_DIR.pid, v1.0.123) is gone, or when
        # the lock is older than 120 s (the daemon's and the supervisor's deadline for one run, so
        # a run that old has been killed). A slow but live start / reload (xtables lock waits,
        # many users and rules) keeps its lock. `continue` only when the break really happened,
        # so a lock that cannot be removed waits (and times out) instead of spinning.
        _lo="$(cat "$LOCK_DIR.pid" 2>/dev/null)"
        case "$_lo" in ''|*[!0-9]*) _lo="" ;; esac
        if { [ -n "$_lo" ] && [ "$_lo" != "$$" ] && ! lock_owner_alive "$_lo"; } \
            || lock_older_than "$LOCK_DIR" 120; then
            rm -f "$LOCK_DIR.up" 2>/dev/null
            rmdir "$LOCK_DIR" 2>/dev/null && continue
        fi
        n=$((n + 1))
        [ "$n" -ge 60 ] && return 1
        sleep 0.5 2>/dev/null || sleep 1
    done
    # Owner pid lives NEXT to the dir (a file inside it would make older scripts' `rmdir`
    # fail). Release removes the lock only while it is still ours: a run whose lock was
    # broken never deletes the next owner's lock on exit.
    cut -d. -f1 /proc/uptime > "$LOCK_DIR.up" 2>/dev/null
    echo "$$" > "$LOCK_DIR.pid" 2>/dev/null
    trap 'acquire_lock_release' EXIT
    trap 'acquire_lock_release; exit 1' INT TERM
    return 0
}

acquire_lock_release() {
    if [ "$(cat "$LOCK_DIR.pid" 2>/dev/null)" = "$$" ]; then
        rm -f "$LOCK_DIR.pid" "$LOCK_DIR.up" 2>/dev/null
        rmdir "$LOCK_DIR" 2>/dev/null
    fi
}

case "${1:-status}" in
    stop)
        # Fail-open path (daemon died / shutdown / uninstall): never skip it. After 30 s
        # of contention, tear down anyway; removing rules can only restore traffic.
        acquire_lock || echo "[ihateads-iptables] WARNING: lock busy for 30s, stopping anyway (fail open)" >&2
        ;;
    start|reload)
        # Never build rules concurrently with another run (NET #10): skip instead. The
        # daemon's 30 s sync re-applies once the other run is done.
        acquire_lock || { echo "[ihateads-iptables] lock busy for 30s; not applying rules now" >&2; exit 2; }
        ;;
    sync)
        acquire_lock || exit 2
        ;;
    grant|grant-package|grant-foreground)
        acquire_lock || { echo "[ihateads-iptables] lock busy for 30s; grant not applied" >&2; exit 2; }
        ;;
esac

case "${1:-status}" in
    start|reload)
        start_rules
        ;;
    stop)
        stop_rules || exit 5
        echo "[ihateads-iptables] Rules stopped and flushed."
        ;;
    sync)
        sync_rules
        exit $?
        ;;
    check)
        check_hooks
        exit $?
        ;;
    grant)
        # grant <uid> [seconds]: short WebUI access for one app (Magisk Action button browser).
        api_grant_add "$2" "$3" || exit 1
        grant_rules
        ;;
    grant-package)
        # grant-package <package> [seconds]
        _gp_uid="$(package_uid "$2")"
        [ -n "$_gp_uid" ] || { echo "[ihateads-iptables] grant: unknown package: $2" >&2; exit 1; }
        api_grant_add "$_gp_uid" "$3" || exit 1
        grant_rules
        ;;
    grant-foreground)
        # grant-foreground [seconds]: the app on screen, i.e. the root manager whose WebUI asks
        # through its root bridge (a manager that is not in API_TRUSTED_PACKAGES).
        _gf_pkg="$(foreground_package)"
        case "$_gf_pkg" in
            ''|android|com.android.systemui) echo "[ihateads-iptables] grant: no app on screen" >&2; exit 1 ;;
        esac
        _gf_uid="$(package_uid "$_gf_pkg")"
        [ -n "$_gf_uid" ] || { echo "[ihateads-iptables] grant: unknown package: $_gf_pkg" >&2; exit 1; }
        api_grant_add "$_gf_uid" "$2" || exit 1
        grant_rules
        ;;
    status)
        show_status
        ;;
    *)
        echo "Usage: $0 {start|stop|reload|sync|check|status|grant <uid> [s]|grant-package <pkg> [s]|grant-foreground [s]}" >&2
        exit 1
        ;;
esac
