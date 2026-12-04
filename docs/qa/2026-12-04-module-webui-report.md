# IHateAds QA — Tester 3 report (packaging, shell scripts, WebUI, release pipeline)

Repo: github.com/ash-iir/ihateads @ `f22ebe3` (v1.0.96), cloned to `ihateads-qa/t3/`.
Phone: KernelSU, Android API 37, kernel 6.6 (android15), **no ip6table_nat** (so it uses the IPv6 mangle/TPROXY path).
Installed module files under `/data/adb/modules/ihateads` are **byte-identical** to the repo (all `.sh`, `scripts/*.sh`, `webroot/*` have matching md5s).
I only inspected the phone; I changed nothing on it.

Counts: **3 High, 7 Medium, 12 Low/Info** (22 total). 8 are confirmed on the device or are certain from the code; the ones marked *suspected* are reasoned from the code and were not reproduced.

---

## HIGH

### H1. Daemon death leaves DNS redirected to a dead port, so there is no DNS (no internet) until reboot
- **Files:** `module/service.sh:75-79`, `src/main.rs:484-486`, `module/scripts/iptables.sh` (no health guard)
- **Evidence:** service.sh kills the old daemon (l.29-38), starts the new one, and if it is gone after 2 s it runs `exit 1` (l.75-79) **before** it reaches `iptables.sh start`, and it never calls `iptables.sh stop`. The rules from the previous run (`IHATEADS_DNS` → `REDIRECT --to-ports 15353` and the v6 TPROXY → 15355) stay in place. The SIGTERM shutdown in `main.rs` only updates module.prop and never tears down the rules. Trigger cases: a zero-reboot update or in-app update whose new binary crashes at start (port conflict, bad config, wrong ABI), or someone killing the daemon. Every app's DNS then goes to a closed port. On the device the rules point at 15353 / 15355 (confirmed with `iptables -t nat -S IHATEADS_DNS` and `ip6tables -t mangle -S IHATEADS_DNS6T`).
- **Fix:** in service.sh, on premature exit run `sh "$MODDIR/scripts/iptables.sh" stop` (fail open). In `main.rs`, run `iptables.sh stop` on a clean shutdown unless a restart marker is set. Optionally have iptables.sh check that `127.0.0.1:$DNS_PORT` is listening before it inserts the OUTPUT jumps.

### H2. The IPv6 DNS listener is bound on `[::]:15355` (UDP + TCP) with INPUT ACCEPT, so it is reachable from the LAN or carrier
- **Files:** `src/dns.rs:2457-2500` (`bind_ipv6_tproxy_udp/tcp` on `[::]`), `module/scripts/iptables.sh` (no INPUT guard)
- **Evidence (device):** `/proc/net/udp6` and `/proc/net/tcp6` show `0000…0000:3BFB` (= `[::]:15355`) listening. `ip6tables -S INPUT` has policy `ACCEPT` and no IHateAds rule. The IPv4 listener is correctly `127.0.0.1:15353`. Any host that can reach the phone's global or link-local IPv6 address (same Wi-Fi, or a carrier without inbound filtering) can use the phone as an open recursive resolver over DoH upstream. That allows amplification, it pollutes the user's query logs and stats, and it costs battery and data. Whether it is reachable from outside depends on the network: *suspected* exploitable, listener **confirmed**.
- **Fix:** add `ip6tables -I INPUT ! -i lo -p udp --dport $DNS6_PORT -j DROP` (and the same for tcp) in `start_dns_v6`, and remove them in `stop_rules`. TPROXY-delivered packets arrive via the table-197 `local ::/0 dev lo` route, so they keep working. Alternatively bind `::1` when `has_ip6_nat`.

### H3. Magisk users cannot unlock the WebUI at all
- **Files:** `module/action.sh` (whole file), `module/webroot/app.js:633`, `src/api.rs:1045-1063`, `module/customize.sh:132`
- **Evidence:** the token is injected only for root/system/shell UIDs or the root-manager packages, or when `?t=<token>` is in the URL. In v1.0.92 the Magisk Action button opened the browser with `?t=`. Since v1.0.93 action.sh only updates filter lists. The Magisk app has no WebUI host, and a browser's UID (Chrome and so on) is not trusted. So on Magisk the page at `http://127.0.0.1:15380` (which customize.sh advertises) always shows "WebUI is locked… or the Magisk Action button", and that button no longer does anything for the WebUI. This does not affect this KernelSU phone.
- **Fix:** on Magisk (`[ -d /data/adb/magisk ]` / `$MAGISK_VER`), make action.sh also run `am start -a android.intent.action.VIEW -d "http://127.0.0.1:15380/?t=$(cat /data/adb/ihateads/webui_token)"`. Alternatively add a long-press or second-press option, and update the 403 message.

---

## MEDIUM

### M1. Release pipeline: versionCode is never stamped and update.json is hand-maintained with no consistency check
- **Files:** `.github/workflows/release.yml:173`, `update.json`, `module.prop`
- **Evidence:** the workflow stamps only `version=${TAG}` and never `versionCode`. A canary tag such as `v1.0.97-canary.1` ships with the previous stable's versionCode (196). Root managers compare versionCode, so a canary looks like "same version" and the manager's update check cannot see it. Nothing asserts tag == `module.prop` version == `update.json.version`, or that `update.json.zipUrl` matches the uploaded asset name. If update.json is committed before CI finishes, managers fetch a 404 zip. Today they are consistent (v1.0.96 / 196 / matching zipUrl).
- **Fix:** derive versionCode from the tag in CI (for example `MAJOR*10000+MINOR*100+PATCH`, with canary N as a lower suffix), and fail the job if tag, module.prop and update.json disagree. Generate update.json in CI as a release asset, or commit it in a post-release step.

### M2. In-app update installs the downloaded ZIP with no integrity check
- **Files:** `src/api.rs:2551-2590`, `.github/workflows/release.yml:202-207`
- **Evidence:** CI publishes `SHA256SUMS.txt`, but `run_update_job` only checks that the file starts with `PK` and then runs `ksud module install` / `magisk --install-module` as root. Integrity rests on TLS alone.
- **Fix:** download `SHA256SUMS.txt` from the same release, verify it before installing, and ideally add a minisign or ed25519 signature checked against a key embedded in the binary.

### M3. No lock between concurrent `iptables.sh` runs *(suspected race)*
- **Files:** `module/scripts/iptables.sh:573-588`. Callers: `src/main.rs:459` (watchdog `start`), `src/api.rs:842` (`reload` on every config save), `module/service.sh:92`
- **Evidence:** each run does `stop_rules` (deletes jumps, `-F`, `-X`) and then `-N/-F/-A` and inserts the jumps. Two overlapping runs, such as a config save during the 300 s watchdog or a rapid series of WebUI toggles, can interleave. Possible results: duplicate rules inside a chain, a chain with no OUTPUT jump (filtering silently off), or `-X` failing while the other run still references the chain. `-w 5` only serializes single iptables calls.
- **Fix:** wrap `start_rules` and `stop_rules` in a lock, for example `mkdir /dev/.ihateads_ipt.lock` with a retry loop and cleanup on trap, or `flock` if toybox has it. Do the same in wireguard.sh.

### M4. Filters tab: the "Shields" and "Scripts" chips show an empty page
- **Files:** `module/webroot/app.js:958-990` (`syncFilterSectionVisibility`), `app.js:1023-1028`, `index.html:594-660`
- **Evidence:** the function toggles `#shields-acc`, `#userscripts-card`, `#custom-url-acc` and `#custom-rules-acc`. **None of these IDs exist in index.html**: those sections moved into bottom sheets (`#sheet-shields`, `#sheet-userscripts`, `#sheet-custom-rules`). Choosing Shields or Scripts hides `#filter-lists` and shows nothing. Custom shows only the custom lists, without the add-URL or rules forms.
- **Fix:** make those chips call `openSheet('shields'|'userscripts'|'custom-rules', …)`, or remove the chips.

### M5. The Certificate Transparency disable does not hold, and uninstall cannot restore it *(partly confirmed)*
- **Files:** `module/scripts/cacert.sh:33-36`, `module/uninstall.sh:332-335`
- **Evidence (device):** `device_config get network_security com.android.org.conscrypt.net.flags.certificate_transparency_default_enabled` returns **`true`**, and `CertificateTransparencyLogList__service_enabled` returns **`true`**. The `put … false` either did not take or was reverted by a server flag sync (device_config puts are not sticky unless sync is disabled). MITM still works on this phone only because of the read-only tmpfs over `/data/misc/keychain/ct` (confirmed mounted in PID 1). The cleanup in uninstall.sh runs when the root manager removes the module at boot, at the post-fs-data stage, before system_server exists, so `device_config delete` cannot run there *(suspected)*. Changing a global security flag at all is also a security-posture concern worth documenting.
- **Fix:** drop the device_config step, or apply it from service.sh after boot_completed with `device_config set_sync_disabled_for_tests` only while the module is active. Run the restore from a boot_completed hook, or not at all.

### M6. The bypass GID 19999 is a real app UID (AID_APP_END = u0_a9999)
- **Files:** `src/main.rs:18`, `module/scripts/iptables.sh:32`, `module/scripts/wireguard.sh:30`
- **Evidence:** every chain does `--gid-owner 19999 -j RETURN`. App UIDs run from 10000 to 19999, and an app's primary GID equals its UID. An app assigned UID 19999 would bypass DNS filtering, the DoT block, the MITM, the per-app firewall and the WG kill switch. This is unlikely, but it happens on devices with heavy install/uninstall churn. On the device the daemon runs as `Gid: 19999` and `stats.json` is group `u0_a9999`.
- **Fix:** use a GID outside the app range, such as 3005–3009-adjacent unused AIDs or 2900–2999 (OEM reserved), or mark daemon sockets with SO_MARK and match `-m mark` instead.

### M7. cacert.sh namespace coverage and APEX source selection
- **File:** `module/scripts/cacert.sh:214-216` and `:87-94`
- **Evidence:** (a) The code still skips `*zygote_next*` and `*_zygote_native*` (REVIEW #4 is still open), so apps forked from those namespaces never get the CA until reboot. (b) With several `/apex/com.android.conscrypt@<ver>` directories present, for example after a mainline update was staged, the first match in glob order is copied over the active store. This can be the older version: removed or distrusted roots come back and new roots are missing *(suspected)*. On this device there is only one (`@373041220`). Injection is **confirmed working**: zygote64 has one cacerts tmpfs mount, and the APEX store lists 122 certs including `5047564e.0`.
- **Fix:** (a) Inject into those namespaces too, or document the exclusion. (b) Prefer the version that `/apex/com.android.conscrypt` is bind-mounted from, by reading `/proc/1/mountinfo` or `apexd` info, or the highest version number.

---

## LOW / INFO

| # | Issue | File:line | Evidence / fix |
|---|---|---|---|
| L1 | `has_ip6_filter` is called but not defined in wireguard.sh | `module/scripts/wireguard.sh:460` | Prints "not found", then falls through via `\|\| command -v ip6tables`. Define the helper or drop it. |
| L2 | `build_module.sh` packages the **host** binary as `-arm64.zip` | `build_module.sh:8,18` | `target/release/ihateadsd` (no `--target`) is x86_64 glibc on a dev box. customize.sh's single-arch path would install a non-running binary. Use `target/aarch64-linux-android/release/` and check with `file`. |
| L3 | Stale update status shown in the WebUI | device `/data/adb/ihateads/update.status` | Contains `"state":"done","target_version":"v1.0.93"` while v1.0.96 is installed. `get_update_status` prefers the file. Clear it on daemon start or when the version changes. |
| L4 | Dead or missing WebUI IDs | `app.js:547,691,803-806` | `wg-kernel-badge` (the "WG Ready / No Kernel WG" badge never appears), `stat-rules`, `stat-rate`, `hero-*` don't exist in index.html. |
| L5 | The watchdog only checks the IPv4 nat jump | `src/main.rs:446-462` | If netd or another module removes the filter (DOT/HTTP/FW) or IPv6 mangle jumps, they are never re-applied *(suspected)*. Check `IHATEADS_DOT` and `IHATEADS_DNS6M` too. |
| L6 | customize.sh deletes the live `bin/` before the old daemon is killed | `module/customize.sh:102` | REVIEW #7 is still open. Also shellcheck SC2115; `LIVE_MOD` is a constant, so it is safe. |
| L7 | service.sh relies on the PID file alone to find a running daemon | `module/service.sh:28-38` | REVIEW #6 is still open. Use the same `pidof` fallback as action.sh. |
| L8 | Live module permissions differ from what the installer intends | device `ls -la /data/adb/modules/ihateads` | `bin/`, `scripts/` and `webroot/` are `drwx------`, and the webroot files are `-rw-------`, while `apply_module_perms` sets 0755/0644. Harmless for root managers. It shows the zero-reboot sync path did not apply the permissions; check the set_perm path in KernelSU. |
| L9 | uninstall.sh deletes ip rules by preference number with no owner check | `module/uninstall.sh:77-87` | `ip rule del pref 9995..9999` can remove another module's rules (such as box/clash) at those preferences. Match `fwmark 0x1ad/0x1ae/0x1af` or `lookup 197/198`. |
| L10 | CI hardening | `release.yml:79,81-83,85-92,144-145` | `cargo test --locked \|\| cargo test` hides lockfile drift. Clippy is only advisory. Shell lint is `sh -n` only (add shellcheck). `${{ inputs.tag }}` is placed straight into shell (injection by anyone who can dispatch; pass it via `env:`). |
| L11 | Docs drift | `README.md` (Element picker section), `CHANGELOG 1.0.92`, `app.js:633` | README still lists `youtube-clean`, `reddit-web-clean` and the other built-in scripts that 1.0.95 removed. The 403 text points Magisk users to the Action button. |
| L12 | Mobile and accessibility | `index.html:5` | `maximum-scale=1,user-scalable=no` turns off pinch-zoom. Consider allowing it. |

**Not bugs (checked):**
- **Repeated service.sh runs:** they do not add duplicate rules (every chain is `-F` and the jump is delete-looped before `-I`). The device shows exactly one jump per chain.
- **Uninstall cleanup:** iptables and ip rules are not persistent, and the user-store CA is removed from `/data/misc/user/0/cacerts-added`. I found no path where a clean uninstall followed by a reboot leaves the phone without internet.
- **WebUI XSS:** all server or user strings that reach `innerHTML` go through `esc()`, including domains, log URLs, app labels, list names, proxy and SNI results, and error messages. The unescaped interpolations are numbers typed by the Rust API (ports, ms, counts) or constants. I found no exploitable sink.
- **API routes:** every path and method the WebUI uses exists in `src/api.rs:222-799`, and the API listens on `127.0.0.1:15380` only.
- **REVIEW.md items:** #2 (IPv6 warning) and #3 (IPv6 TCP 53 TPROXY) are fixed, #5 is mitigated with a backup, and #4, #6 and #7 are still open (M7, L7, L6).

**shellcheck** (`-s sh`, all module scripts plus build_module.sh): 13 findings, none functional. 4× SC2086 (intentional word-splitting of `$IPT_WAIT` / `$ITEMS`), SC2034 `SKIPUNZIP`, SC2115, 2× SC2012, SC2018/SC2019, and SC3040/SC3028/SC3054 in build_module.sh (it is bash, so these are false positives).
