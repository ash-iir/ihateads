# IHateAds — networking / iptables audit (2026-12-04)

Scope: `module/scripts/iptables.sh`, `module/scripts/wireguard.sh`, `module/service.sh`, `module/uninstall.sh`,
`src/main.rs` (watchdog, shutdown, setgid), `src/api.rs` (reload trigger), `src/dns.rs` (listeners, upstream).
Base: worktree `work/net-ipt` @ 51f6c79 (v1.0.98-canary.3, after the tcp/853 tcp-reset fix). Static review only, no device access.
Device context: Android 17 test device, KernelSU, the test carrier LTE dual-stack on rmnet_data4, IMS IPv6-only on rmnet_data2/3,
Private DNS opportunistic; dnsresolver logged IPv6 UDP/53 timeouts (2.4 s avg, 4/5) around a daemon restart.

Ranked by user impact. Severity = what a normal user feels (hang/break > slow > leak).

---

## 1. HIGH — Restart leaves DNS redirected to a closed port for 3–10 s (IPv6/TPROXY = silent drop → the 2.4 s timeouts you saw)

**Where:** `module/service.sh:27-44` (restart marker keeps rules), `:82-108` (fixed `sleep 2`, then rules re-applied without a readiness check);
`src/main.rs:497-511` (old daemon skips `iptables.sh stop` when the marker exists); `src/main.rs:189` (`filter.load_from_disk` runs
synchronously **before** the DNS task is spawned at `:276`); `iptables.sh:397-400` (TPROXY).

**What happens:** service.sh touches `/dev/.ihateads_restarting`, SIGTERMs the old daemon (which therefore *keeps* the REDIRECT/TPROXY rules),
sleeps 1 s, SIGKILLs, starts the new binary, sleeps 2 s, then runs `iptables.sh start` (which re-points at the same ports). The new daemon
only binds 15353/15355 after loading every filter list and the CA. For that whole window:
- IPv4 (nat REDIRECT → 127.0.0.1:15353, nothing bound): ICMP port-unreachable → netd gets ECONNREFUSED on both servers → immediate SERVFAIL → apps show `ERR_NAME_NOT_RESOLVED`.
- IPv6 without ip6table_nat (mangle MARK + TPROXY): `TPROXY` with no matching socket returns `NF_DROP` → **silent drop** → netd waits the full per-server timeout and retries → exactly the "IPv6 UDP 53 timeout, ~2.4 s, 4 of 5" pattern.
- `iptables.sh start` itself also runs `stop_rules` first (see #3), so the end of the window is a burst of unfiltered/half-filtered DNS.

**Fix (fail open, then make-before-break on readiness):**
```sh
# service.sh — replace the restart-marker strategy
# after killing the old daemon:
sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1   # fail open: a few s unfiltered beats no DNS
# ...start daemon as today, then instead of `sleep 2`:
port_hex() { printf '%04X' "$1"; }
P4="$(port_hex "$(sed -n 's/.*"dns_port"[^0-9]*\([0-9]*\).*/\1/p' /data/adb/ihateads/config.json | head -1)")"; [ "$P4" = "0000" ] || [ -z "$P4" ] && P4=3BF9
P6="$(port_hex "$(sed -n 's/.*"dns6_port"[^0-9]*\([0-9]*\).*/\1/p' /data/adb/ihateads/config.json | head -1)")"; [ "$P6" = "0000" ] || [ -z "$P6" ] && P6=3BFB
i=0
while [ $i -lt 60 ]; do               # up to 30 s for list loading
    grep -q ":$P4 " /proc/net/udp 2>/dev/null && grep -q ":$P6 " /proc/net/udp6 2>/dev/null && break
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    sleep 0.5; i=$((i+1))
done
```
and in `src/main.rs` drop the `RESTART_MARKER` branch (always `iptables.sh stop` on SIGTERM). Better still: spawn the DNS task first and load
lists in the background (serve with an empty/partial filter for the first second rather than not at all).

---

## 2. HIGH — Hard daemon death (abort, SIGKILL, OOM, `panic` outside a supervised task) = whole-phone DNS outage until reboot

**Where:** `module/service.sh:59-108` (starts daemon detached, nobody watches it afterwards); `src/main.rs:396-470` (the only watchdog
lives *inside* the daemon); `src/main.rs:483-489` (cleanup only on SIGTERM/SIGINT).

**Effect:** any non-graceful exit (Rust `abort` on alloc failure/stack overflow, `kill -9` from an OEM killer like OPLUS HANS/Athena
despite `oom_score_adj -1000`, a panic in `async_main` itself) leaves REDIRECT/TPROXY in place pointing at dead ports → v4 instant
`NXDOMAIN/SERVFAIL`, v6 timeouts, for every app, until reboot or the user opens the WebUI (which is also dead). Fail-closed.

**Fix:** a tiny shell supervisor in service.sh (respawn, and fail open while down):
```sh
( while :; do
    sleep 10
    PID="$(cat "$PID_FILE" 2>/dev/null)"
    [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && continue
    [ -f /dev/.ihateads_restarting ] && continue          # a deliberate restart is in progress
    sh "$MODDIR/scripts/iptables.sh" stop </dev/null >/dev/null 2>&1   # fail open immediately
    IHATEADS_IMMEDIATE=1 sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1   # respawn (re-applies rules after readiness, #1)
    exit 0                                               # the new service.sh starts its own supervisor
  done ) </dev/null >/dev/null 2>&1 &
```
(Guard against double supervisors with a pidfile, and rate-limit respawns, e.g. give up after 5 crashes in 5 min and stay fail-open.)

---

## 3. HIGH — Every reload is a non-atomic tear-down/rebuild of ~60–150 separate iptables calls; failures are silent

**Where:** `iptables.sh:589-607` (`start_rules` = `stop_rules` then rebuild), every `ipt4`/`ipt6` call (no return-code checks),
`iptables.sh:37-41` (wait-flag detection), `:642-657` (lock gives up after 30 s and **continues unlocked**),
`src/api.rs:833-847` (`trigger_iptables_reload` on *every* config POST, toggle, reset, browser auto-select).

**Effects:**
- On Android every `iptables` exec dumps and rewrites the whole table (netd's filter table has hundreds of `bw_*/fw_*/st_*/oem_*` rules):
  typically 30–150 ms per call → a reload takes several seconds. During it: DNS goes straight to the carrier (leak), DoT 853 is open (netd's
  opportunistic validation can succeed in that window and later get reset), the per-app firewall is off, QUIC per-UID rejects are off.
  Changing any WebUI setting (even a tuning slider) opens this window.
- `IPT_WAIT` detection runs `iptables -w 5 -L -n`; if netd holds the xtables lock >5 s at that moment (network change, tethering), detection
  "fails", `IPT_WAIT=""`, and **every** subsequent call fails instantly with "Another app is currently holding the xtables lock". Because
  `stop_rules` already ran, the result is "no rules at all" until the 300 s watchdog — and the watchdog only checks the v4 nat jump (#11).
- Even with `-w 5`, a single timed-out `-I OUTPUT 1 -j IHATEADS_DNS` leaves a fully built but unhooked chain.
- Lock: after 30 s a second reload proceeds without the lock → interleaved `-D/-I` of the same jumps (the exact race the lock comment warns about).

**Fix:** build each family once and commit atomically with `iptables-restore --noflush -w` (netd itself uses iptables-restore), make-before-break:
```sh
IPT_W="-w 10"; iptables -w 1 -V >/dev/null 2>&1 || IPT_W=""   # -V does not need the lock
apply_v4() {
  {
    echo '*nat'
    echo ":$DNS_CHAIN - [0:0]"            # ':' declares AND flushes the chain inside the transaction
    echo "-A $DNS_CHAIN -o lo -j RETURN"
    echo "-A $DNS_CHAIN -d 127.0.0.0/8 -j RETURN"
    echo "-A $DNS_CHAIN -m owner --gid-owner $BYPASS_GID -j RETURN"
    for u in $EXCLUDED_UIDS; do echo "-A $DNS_CHAIN -m owner --uid-owner $u -j RETURN"; done
    echo "-A $DNS_CHAIN -p udp --dport 53 -j REDIRECT --to-ports $DNS_PORT"
    echo "-A $DNS_CHAIN -p tcp --dport 53 -j REDIRECT --to-ports $DNS_PORT"
    echo 'COMMIT'
    echo '*filter'
    echo ":$DOT_CHAIN - [0:0]"
    # ... same for DOT/HTTP/FW
    echo 'COMMIT'
  } | iptables-restore --noflush $IPT_W || { echo "v4 restore failed" >&2; return 1; }
  # hook jumps only if missing (no delete/re-insert window)
  iptables $IPT_W -t nat -C OUTPUT -j "$DNS_CHAIN" 2>/dev/null || iptables $IPT_W -t nat -I OUTPUT 1 -j "$DNS_CHAIN"
  iptables $IPT_W -t filter -C OUTPUT -j "$DOT_CHAIN" 2>/dev/null || iptables $IPT_W -t filter -I OUTPUT 1 -j "$DOT_CHAIN"
}
```
`start_rules` must **not** call `stop_rules` first; only remove jumps for features that are now disabled. Also: debounce
`trigger_iptables_reload` (coalesce calls within ~500 ms, one in flight) and only call it when an iptables-relevant key changed
(`enabled, *_port, https_*, sni_proxy_rules, excluded_uids, gaming_uids, firewall_rules`). On lock timeout, `exit 1` instead of continuing.

---

## 4. HIGH (WireGuard users) — Generic `-j REJECT` on TCP in kill switch / IPv4-only-tunnel IPv6 block / per-app firewall: same soft-error hang as the tcp/853 bug

**Where:** `wireguard.sh:421` (`IHATEADS_WG6_BLK … -j REJECT`), `:453,456` and `:485,488` (`IHATEADS_WG_KS … -j REJECT`),
`iptables.sh:563,566,567,573` (`IHATEADS_FW … -j REJECT`).

**Effect:** default REJECT emits ICMP(v6) port-unreachable. For a TCP socket rejected in *OUTPUT* this is the same soft error you
just proved on 853: `connect()` keeps retransmitting SYNs instead of failing.
- `WG6_BLK` exists precisely "so dual-stack apps fall back immediately to IPv4". On the test carrier (dual-stack) with an IPv4-only WG profile, every
  connect to an AAAA address stalls: Chrome recovers via Happy Eyeballs after ~300 ms per connection; OkHttp/Java/most apps try the IPv6
  address first and sit until their connect timeout (10–30 s) → "everything loads slowly / apps spin" with the VPN on.
- Kill switch and per-app firewall: blocked apps hang for their full connect timeout instead of showing "no connection" (bad but intended block).

**Fix:** reset TCP explicitly, ICMP for the rest (UDP gets ECONNREFUSED fast, that part is fine):
```sh
# wireguard.sh:421
ipt6 -t filter -A "$WG_V6BLK_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
ipt6 -t filter -A "$WG_V6BLK_CHAIN" -j REJECT --reject-with icmp6-adm-prohibited
# wireguard.sh KS v4 (:456) / v6 (:488), and the include-mode per-UID variants (:453, :485)
ipt4 -t filter -A "$WG_KS_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
ipt4 -t filter -A "$WG_KS_CHAIN" -j REJECT --reject-with icmp-admin-prohibited
# iptables.sh apply_fw_chain: add a TCP reset rule before each generic REJECT
$cmd -t filter -A "$FW_CHAIN" -o wlan+ -p tcp -m owner --uid-owner "$uid" -j REJECT --reject-with tcp-reset
$cmd -t filter -A "$FW_CHAIN" -o wlan+ -m owner --uid-owner "$uid" -j REJECT
```

---

## 5. HIGH (WireGuard) / MEDIUM (TLS pool) — Network-change detection is blind to IPv4 and default-network changes

**Where:** `src/main.rs:534-563` (`read_proc_net_fingerprint`), used by the watcher at `:400-440`; `wireguard.sh:57-71,265-280`;
`iptables.sh:532-546,552,570-574`.

**Effect:** `/proc/net/route` only lists the **main** table. Android keeps every default route in per-network tables (`wlan0`, `rmnet_data4`, …),
so the "routes" half of the fingerprint is always empty; only global IPv6 addresses are compared. Not detected:
- Wi-Fi without IPv6 ↔ LTE while mobile data stays up (Android's default "mobile data always active") — rmnet's v6 address never changes.
- IPv4-only Wi-Fi A → Wi-Fi B.
Consequences: (a) WireGuard's `fwmark 0x1ae lookup <old table>` (pref 9997) and endpoint rule (9996) keep pointing at the old network's table;
when that table disappears the outer UDP falls through to netd's rules / `unreachable` → **tunnel dead until manual reconnect** (with kill
switch: no internet at all). (b) `dns::clear_tls_pool()` is not called → first DoH queries after the switch wait on dead TLS sockets.
(c) `IHATEADS_FW`'s `-o wg_ihateads` rule is computed from `get_active_net_type()` only at reload time and never refreshed on network change.

**Fix:** fingerprint the default network and all interface addresses (cheap, no fork):
```rust
// main.rs read_proc_net_fingerprint(): add IPv4 addresses via getifaddrs
unsafe {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if libc::getifaddrs(&mut ifap) == 0 {
        let mut p = ifap;
        while !p.is_null() {
            let ifa = &*p;
            if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                if name != "lo" {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    routes.push(format!("{}:{:08x}", name, sin.sin_addr.s_addr));
                }
            }
            p = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
}
```
plus (every tick, or when WG is active) the default-network line: `ip rule show | grep 'fwmark 0x0/0xffff iif lo lookup'` — that `lookup <iface>`
is what actually changes on Wi-Fi↔LTE. On change also re-run `iptables.sh reload` when firewall rules with `wg_ihateads` exist. Long term:
subscribe to rtnetlink (`RTMGRP_IPV4_IFADDR|RTMGRP_IPV6_IFADDR|RTNLGRP_IPV4_RULE|RTNLGRP_IPV6_RULE`) instead of 15 s polling.

---

## 6. MEDIUM-HIGH — All port-53 traffic (IMS, VPN, NAT64 discovery, captive portals) is answered by the public DoH upstream

**Where:** `iptables.sh:339-348` / `:361-370` / `:379-385` (no interface/network exemption), `src/dns.rs:1653-1700` (`forward_upstream`
always uses `upstream_dns`/`fallback_dns`, never the original server; the TPROXY path even knows `orig_dst`, `dns.rs:2818-2837`).

**Effects** (each conditional on the network, but all are "breaks"):
- **IMS** (your rmnet_data2/3): any P-CSCF/ePDG lookup (`*.3gppnetwork.org`, `ims.mncXXX…`, `epdg.epc.…` for VoWiFi) goes to Cloudflare/Quad9 →
  NXDOMAIN. Carriers that hand P-CSCF via PCO are unaffected; ones relying on DNS (common for VoWiFi ePDG) lose VoWiFi / VoLTE re-registration.
  Note the TPROXY MARK also overwrites netd's fwmark (netId), so the answer path is via the internet network either way.
- **Third-party VPN apps / corporate VPN** (tun0, ipsec): queries to the VPN's resolver (10.x) are hijacked; internal hostnames fail, and
  public lookups leak outside the VPN (daemon runs as UID 0, usually outside the VPN uid range).
- **IPv6-only networks with NAT64**: netd's NAT64 prefix discovery (`ipv4only.arpa AAAA`) gets a non-DNS64 answer → no prefix → clat never starts
  → IPv4-only sites/apps unreachable (unless the network advertises PREF64 in RAs).
- Captive portals / home routers resolving local names (`fritz.box`, `*.lan`, `router.asus.com` locally) fail.

**Fix:** (a) In the daemon, for `*.3gppnetwork.org`, `ipv4only.arpa`, reverse zones (`*.arpa`), single-label and `is_local_or_private_domain()`
names, forward to the **original destination** (TPROXY `orig_dst`; for v4 REDIRECT read it with `IP_RECVORIGDSTADDR` on the UDP socket /
`SO_ORIGINAL_DST` on TCP), from a GID-19999 socket so it is not re-intercepted. (b) In iptables, never hijack VPN interfaces:
```sh
for ifp in tun+ ppp+ ipsec+ wg+ ; do   # wg+ is fine: our own wg_ihateads DNS is already handled by GID bypass
  ipt4 -t nat -A "$DNS_CHAIN" -o "$ifp" -j RETURN
  ipt6 -t nat -A "$DNS_CHAIN" -o "$ifp" -j RETURN   # and the DNS6M mangle chain
done
```
(insert before the REDIRECT rules; exclude `wg_ihateads` explicitly if you want our own tunnel's DNS filtered).

---

## 7. MEDIUM (WireGuard on Wi-Fi) — Kill switch and IPv6-block chains reject ICMPv6 Neighbor Discovery and multicast

**Where:** `wireguard.sh:400-423` (`IHATEADS_WG6_BLK`), `:461-490` (`IHATEADS_WG_KS` v6). Exemptions: `lo, ::1, fe80::/10, fc00::/7, marks, dport 53`.

**Effect:** kernel-generated NDP goes through `ip6tables OUTPUT`. Neighbor Solicitations go to solicited-node multicast `ff02::1:ffXX:XXXX`,
Router Solicitations to `ff02::2`, MLD reports to `ff02::16` — none are exempted → REJECTed. On Wi-Fi (rmnet is NOARP, so LTE is unaffected)
the phone cannot resolve the router's MAC for IPv6: the explicitly-allowed IPv6 DNS (`--dport 53 RETURN`) still times out, RA refresh fails,
and with an IPv6 WG endpoint the tunnel itself cannot come up. Also blocks ICMPv6 Packet-Too-Big → PMTU black holes on the outer path.

**Fix:** add before the REJECT in both v6 chains:
```sh
ipt6 -t filter -A "$CHAIN" -p icmpv6 -j RETURN          # NDP, RS/RA, MLD, PTB, echo
ipt6 -t filter -A "$CHAIN" -d ff00::/8 -j RETURN        # other link/site multicast (mDNS etc.)
```
and for the v4 kill switch: `-d 255.255.255.255 -j RETURN`, `-d 224.0.0.0/4 -j RETURN`, `-p icmp -j RETURN`.

---

## 8. MEDIUM — `excluded_uids` does not exempt DNS resolved by netd (i.e. almost all app lookups)

**Where:** `iptables.sh:256-265` used in `start_dns_v4/v6` (`:344,366,382`) and `start_dot_block` (`:418,432`).

**Effect:** `xt_owner --uid-owner` matches the credentials of the process that *created* the socket (`file->f_cred`). Normal app lookups
(`getaddrinfo`/`InetAddress`) are sent by netd's DnsResolver (UID 0/GID 0); its `fchown()` to the app UID changes `sk_uid` for eBPF accounting
but not `f_cred`. So an excluded app's lookups are still filtered and redirected; only apps doing their own DNS (Chrome async DNS, hard-coded
resolvers) are exempted. User-visible: "I excluded my banking app / rewarded-ads game and it's still broken." WG `uidrange` exclusions are
unaffected (they use `sk_uid`).

**Fix:** iptables cannot see the requesting app for netd traffic. Options: (a) state it in the WebUI next to "Excluded apps" ("DNS blocking still
applies; use the allowlist for their domains"); (b) offer "allowlist domains contacted by this app" from the per-app stats; (c) if an
eBPF-capable approach is ever added, match on `sk_uid` instead. Do not claim full exclusion.

---

## 9. MEDIUM — Per-app firewall misses clat, Unisoc/other modem interfaces, Wi-Fi Direct, and all non-user-0 UIDs

**Where:** `iptables.sh:563-567` (`wlan+`, `rmnet+`, `ccmni+`), `:539-545`; app list from `pm list packages -U` (`src/api.rs:893`,
`src/config.rs:1154`) = user 0 only; `--uid-owner "$uid"` exact match.

**Effects (leaks of a block the user set):**
- 464xlat: on IPv6-only carriers or IPv6-only Wi-Fi, an app's IPv4 sockets egress `v4-rmnet_dataX` / `v4-wlan0` (clat tun). `rmnet+` does not
  match `v4-rmnet…`; clatd then re-emits it as its own (UID clat) traffic → "block mobile data" silently doesn't block IPv4.
- Unisoc/Spreadtrum: `seth_lte*`, `sipa_eth*`; some Qualcomm builds `r_rmnet_data*`; MediaTek also `ccemni*` on a few; Wi-Fi Direct `p2p*`, STA+STA `wlan1` is OK.
- Work profile / secondary users / Private Space (Android 15+): app UIDs are `userId*100000 + appId`; rules only cover user 0.
- The firewall uses generic REJECT on TCP (see #4).

**Fix:**
```sh
WIFI_IFS="wlan+ v4-wlan+ p2p+"
MOBILE_IFS="rmnet+ r_rmnet+ v4-rmnet+ ccmni+ ccemni+ v4-ccmni+ seth_lte+ sipa_eth+ v4-seth_lte+ pdp+"
for app_uid in $(all_user_uids "$uid"); do   # expand appId across /data/system/users/*
  for ifp in $MOBILE_IFS; do
    $cmd -t filter -A "$FW_CHAIN" -o "$ifp" -p tcp -m owner --uid-owner "$app_uid" -j REJECT --reject-with tcp-reset
    $cmd -t filter -A "$FW_CHAIN" -o "$ifp" -m owner --uid-owner "$app_uid" -j REJECT
  done
done
# all_user_uids: appid=$((uid % 100000)); for u in $(ls /data/system/users | grep -E '^[0-9]+$'); do echo $((u*100000+appid)); done
```
Same expansion is worth doing for `excluded_uids`, `https_uids`, `gaming_uids` (an excluded app in the work profile is currently MITM'd/QUIC-blocked).
`--uid-owner A-B` ranges are supported if you prefer one rule per user.

---

## 10. MEDIUM (WireGuard) — `reload-exclude` (every network change + every excluded_uids/tuning save) tears down kill switch and routing first, unlocked

**Where:** `wireguard.sh:582-605` → `apply_policy_rules` (`:261` `cleanup_policy_rules`) and `apply_firewall_rules` (`:302` `cleanup_firewall`);
no lock; launched concurrently with `iptables.sh reload` from `src/api.rs:371-377` and from the network watcher `src/main.rs:423-433`.

**Effect:** during the rebuild (seconds, see #3) the kill switch is gone, MASQUERADE is gone and the 0x1af mark chain is gone → traffic leaks to the
bare network (kill switch defeated exactly on network change, the moment it matters). Also the `pref 9997` self-mark rule is deleted then re-added →
WG outer packets briefly hit `local_network`/unreachable → TCP retransmits / QUIC loss spikes on every save.

**Fix:** reuse the same lock dir as iptables.sh (or a shared `/dev/.ihateads_net.lock`), and make-before-break: build `IHATEADS_WG_KS` etc. via
`ip6tables-restore --noflush` (chain declaration flushes atomically), keep the OUTPUT jumps in place, and for policy rules add the new rule before
deleting the old one (`ip rule add … pref 9997` then `ip rule del` the stale `lookup <oldtable>` entry only if the table changed).

---

## 11. LOW-MEDIUM — Survival watchdog only checks one of ~10 hooks

**Where:** `src/main.rs:445-463` (only `iptables -t nat -C OUTPUT -j IHATEADS_DNS`).

**Effect:** missing v6 jumps, filter `IHATEADS_DOT`, mangle `IHATEADS_DNS6M`/`DNS6T`, or the `ip -6 rule pref 9999` go unnoticed. The worst case:
netd's `RouteController::Init` (netd restart after a crash / system_server restart) flushes all non-default `ip rule`s; the mangle MARK survives,
so IPv6 DNS is marked `0x1ad` but no longer routed to `lo` → the mark also lost netd's netId bits → packets hit `unreachable`/wrong table →
**IPv6 DNS black-holed** until the next full reload. DoT jump loss = silent Private DNS bypass.

**Fix:** a `status --check` mode in iptables.sh that verifies every expected hook (`-C` for each jump, `ip -6 rule show pref 9999 | grep -q`,
chain non-empty) and returns non-zero; call it from the watchdog and re-run `start` on failure.

---

## 12. LOW — Bypass GID 19999 equals `AID_APP_END`

**Where:** `iptables.sh:35`, `wireguard.sh:30`, `src/main.rs:18`.

**Effect:** Android app UIDs are 10000–19999 and each app's primary GID equals its UID. An app installed as UID 19999 (rare; needs ~10 000 UID
allocations on the device) would bypass DNS redirect, DoT block, MITM and the per-app firewall. Also any future per-user use collides
(`1019999` etc. are fine, so this is only user 0).
**Fix:** use a GID from the OEM-reserved range that no app can hold, e.g. `2950` (AID_OEM_RESERVED_START 2900–2999), keeping the env override.

---

## Checked and OK (no change needed)

- QUIC `udp/443 -j REJECT` per UID: ICMP port-unreachable is a hard error for connected UDP; Chrome/Cronet race TCP and mark QUIC broken → fast fallback.
  Minor leak only: QUIC on non-443 Alt-Svc ports is not blocked.
- `udp/853 -j REJECT` (DoQ): fine for UDP. `tcp/853 tcp-reset` fix is correct for both families.
- IPv6 no-nat MITM fallback (`tcp 80/443 tcp-reset`): correct choice; Happy Eyeballs falls back to IPv4 immediately.
- `IHATEADS_DNS6IN` INPUT guard: TPROXY'd/REDIRECTed DNS arrives via `lo`, so it is not dropped.
- config.json save is atomic (tmp + fsync + rename), so the shell parsers never read a half-written file.
- `ip -6 rule fwmark 0x1ad` at pref 9999 sits before netd's rules; daemon reply sockets carry SO_MARK 0x1ad → routed back via table 197 correctly.
- Nit: `wireguard.sh:460` calls `has_ip6_filter`, which is not defined in wireguard.sh (falls through to `command -v`; harmless but prints "not found").

## Suggested on-device checks (read-only)

```sh
ip6tables -t nat -L OUTPUT -n >/dev/null && echo nat6=yes || echo nat6=no      # which IPv6 path (#1) applies
grep -c '' /proc/net/route; ip rule | grep 'fwmark 0x0/0xffff'                   # #5: main table has no default route
time sh /data/adb/modules/ihateads/scripts/iptables.sh reload                    # #3: size of the no-rule window
# #1: during `IHATEADS_IMMEDIATE=1 sh service.sh`, in parallel:
while :; do date +%T.%N; grep -c ':3BFB ' /proc/net/udp6; ip6tables -t mangle -S IHATEADS_DNS6M 2>/dev/null | wc -l; sleep 0.2; done
```
