<a id="top"></a>
<div align="center">

<p><sub>🌐 <b>English</b> · <a href="docs/README.zh-CN.md">简体中文</a> · <a href="docs/README.zh-TW.md">繁體中文</a> · <a href="docs/README.hi.md">हिन्दी</a> · <a href="docs/README.es.md">Español</a> · <a href="docs/README.ar.md">العربية</a> · <a href="docs/README.pt-BR.md">Português</a> · <a href="docs/README.ru.md">Русский</a> · <a href="docs/README.ur.md">اردو</a> · <a href="docs/README.id.md">Bahasa Indonesia</a> · <a href="docs/README.fr.md">Français</a> · <a href="docs/README.de.md">Deutsch</a> · <a href="docs/README.ja.md">日本語</a> · <a href="docs/README.ko.md">한국어</a> · <a href="docs/README.tr.md">Türkçe</a> · <a href="docs/README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/design/hero-dark.svg">
  <img src=".github/assets/design/hero-light.svg" width="100%" alt="IHateAds: root ad blocker for Android. No reboot, no VPN slot, ad blocking on your hotspot too.">
</picture>

<p><b>The Android ad blocker that's more than a hosts file.</b><br>
A root module for KernelSU, Magisk and APatch: DNS and in-page HTTPS filtering, a per-app firewall and network-level blocking for your hotspot devices, in one Rust daemon. Your VPN slot stays free.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src=".github/assets/design/cta-download.svg" width="300" alt="Download the latest IHateAds ZIP"></a>

<sub>One ZIP for every phone · Android 10–17+ · signed, verified updates · <a href="https://github.com/ash-iir/ihateads/releases">all releases</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

</div>

| **Get started** | **Explore** | **Help & project** |
| :--- | :--- | :--- |
| [Install](#install) · [Verify download](#verify) | [Features](#features) · [All features](#all-features) | [FAQ](#faq) · [Troubleshooting](#troubleshooting) |
| [WebUI](#webui) · [Configuration & CLI](#configuration--cli) | [Compare](#compare) · [Under the hood](#under-the-hood) | [Uninstall](#uninstall) · [Contributing & community](#contributing--community) |

---

## Install

Needs a rooted phone on **Android 10–17+** with **KernelSU**, **APatch** or **Magisk**.

1. Download `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) from [Releases](https://github.com/ash-iir/ihateads/releases/latest). One universal ZIP covers all four ABIs.
2. In your root manager, open **Modules → Install from storage** and pick the ZIP.
3. Done. Protection starts in about 2 seconds, with **no reboot**.

**Open the WebUI:** tap **WebUI** next to IHateAds in KernelSU or APatch. On Magisk, use KsuWebUI or MMRL, or tap the module's **Action** button. You can also open `http://127.0.0.1:15380` in a browser once the WebUI port is awake (the port opens while the WebUI is in use; run `ihateadsd --wake-api` to wake it — see [Configuration & CLI](#configuration--cli)).

> The module includes an offline animated banner. Some managers show a still image or only the text description.

<a id="verify"></a>
<details>
<summary><b>Verify a download (optional)</b></summary>

Each release has `SHA256SUMS.txt` and its Ed25519 signature `SHA256SUMS.txt.sig`. Put both next to the ZIP and run:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

You should see `ihateads-v…-universal.zip: OK` and `Signature Verified Successfully` (needs OpenSSL 3.0 or newer). The in-app updater runs the same check before it installs an update.

</details>

---

## Features

<div>
<p><a href="#all-features"><img src=".github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Ads gone on your phone and hotspot.</b> Every app on the phone, plus the laptops and TVs you share it with.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Clean web and YouTube.</b> Removes YouTube ads, cookie banners, popups and anti-adblock walls.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Tap to hide anything.</b> Pick a stubborn banner in the page and it's gone for good.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>See what every app contacts.</b> Live per-app DNS log with one-tap allow or block, plus a per-app firewall.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard without the VPN slot.</b> Kernel WireGuard, proxies and a Kill Switch; other VPN apps still work.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Fails open, never locks you out.</b> If the daemon stops, the redirect rules clear and logs stay in RAM. (An intentionally enabled Kill Switch keeps traffic blocked by design — see the [FAQ](#faq).)</p>
</div>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/design/hotspot-dark.svg">
  <img src=".github/assets/design/hotspot-light.svg" width="640" alt="Your phone shares its hotspot with a TV, a laptop and a tablet. IHateAds blocks ads, trackers, pop-up ads and most cookie banners at the network level for each one, with nothing to install on them.">
</picture>
</div>

<a id="all-features"></a>
### All features

#### Encrypted DNS engine (DoH / DoT / IPv6)
- LRU cache with DoH and DoT connection pooling, flushed automatically on Wi-Fi / Mobile / Dual-SIM switches.
- 4 block modes: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Built-in DNS Speed Test, DNS Leak Test (with WireGuard on, it also warns when IPv6 traffic goes around the tunnel), DNS Rebinding Protection and optional SafeSearch (Google, YouTube, Bing, DuckDuckGo).
- **Trusted Wi-Fi**: on your own Wi-Fi networks, pause the protections you choose (DNS blocking, HTTPS filtering, firewall, VPN); they come back on their own when you leave.
- **Phone maker trackers**: on Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo and iQOO phones, Filters shows a one-tap card that blocks the trackers built into that phone.
- Curated DNS lists from HaGeZi, OISD, AdGuard, StevenBlack and Peter Lowe, refreshed automatically on your schedule (every 6 h to 7 days, default 24 h, optional time of day and Wi-Fi only) or by hand.
- **Settings → Advanced settings**:
  - how long blocks are remembered, your own block address, bootstrap DNS, and names that go to your Wi-Fi's own DNS (router, intranet);
  - hiding Encrypted Client Hello, a test before a new DNS server is saved, extra HTTPS ports, IP ranges that are never filtered, and apps allowed to keep QUIC;
  - a **Debug** tab that records a HAR file of filtered traffic and a per-page log of scriptlets, errors and hidden elements.

#### Selective HTTPS filtering
- Runs only on the browsers and apps you choose (Chrome, DuckDuckGo and Brave set up automatically; Firefox/Gecko excluded by default). Banking, payments, video streams and downloads always pass straight through.
- Filter engine (adblock-rust) for the filtered browsers: network rules, cosmetic filters and scriptlets from the web filter lists (uBlock filters with quick fixes, unbreak, privacy and badware, EasyList, EasyPrivacy, Fanboy, URLhaus, the Brave lists and a regional list). Removes YouTube ads, cookie consent banners and tracker requests; the scriptlet library is downloaded at run time like a filter list.
- Also hides anti-adblock walls and collapses empty ad containers.
- **Auto-reject cookie banners** (Filters → Shields, on by default): cookie popups are answered with **Reject all** or **Only necessary**, so sites remember your no. It never taps an Accept button and never opens another page.
- **Scam warning page** (Filters → Shields, on by default): when a filtered browser opens a blocked site that a security list marks as scam or phishing, it shows a clear warning page instead of a connection error, with **Close tab** (Chrome), **Go back**, **Continue anyway** (allowed for 1 hour) and **Add to allow list**. The site itself is never contacted. Uses the security lists you have on (uBO Badware Risks by default; HaGeZi TIF and Badware Hoster when you turn them on).
- In-page element picker: tap a banner to hide it for good; **Parent** and **Child** fine-tune what gets picked.
- Runs your own UserScripts with the standard `GM_*` script API: one-tap install from script stores (shows what a script asks for first), cross-site requests limited to the script's `@connect` hosts, menu commands, downloads to the Download folder, update checks, recent errors, and per-script options to switch a script off on chosen sites, run it on mobile (`m.`) sites or load its sites as the desktop site.
- Leaves CAPTCHAs (Cloudflare Turnstile, hCaptcha, reCAPTCHA), login/OAuth dialogs and search bars alone.

#### Privacy Shield
- Strips tracking parameters (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` and more) before requests leave your phone.
- **Clean links**: the address bar, links you long-press and copy, and the sites' own **Copy link** and **Share** buttons give clean links too.
- **Privacy report** (Home → Statistics): a ready-to-share picture of how many ads and trackers were blocked and where the blocked servers are. Made on the phone, numbers only; app names appear only if you switch them on.
- Blocks WebRTC local IP leaks while Google Meet, Discord and WhatsApp Web calls keep working.
- Sends Global Privacy Control (GPC) headers and masks battery fingerprinting.

#### WireGuard, proxy and firewall
- Kernel WireGuard (`wg0.conf`), SOCKS5 and HTTP proxy profiles with a strict IPv4 + IPv6 Kill Switch, without Android's VPN slot.
- Scan Live finds working public proxies and swaps out one that goes offline; the proxy card shows whether it answers, its speed and a **Check now** button.
- If your own WireGuard server stops answering, IHateAds reconnects once and then turns the VPN off so the internet keeps working (with the Kill Switch on, traffic stays blocked by design).
- Include/exclude split tunneling with Work Profile and Clone App support.
- Per-app firewall (Wi-Fi / Mobile / Both, roaming only, local network, on a schedule, and new apps blocked from the start), Gaming Bypass and a full App Bypass list. SNI/DPI bypass rules per domain or app.
- **Focus mode** (Apps → Firewall): cut the apps you mark off the internet for 30 minutes, 1 hour or 2 hours, or at set times. It ends by itself; **Stop** ends it early.

#### 5G and Dual-SIM hotspot
- Hotspot devices get ads, trackers, pop-up ads and most cookie banners blocked at the network level, with nothing to install on them.
- Fast recovery after a network or SIM switch flushes stale sockets and DNS automatically.
- IPv4 + IPv6 MSS clamping, so hotspot video streaming does not stall.

#### CA trust that plays nicely
- Zero-reboot CA trust for Conscrypt APEX and the user CA store, with Certificate Transparency handled.
- Make any CA certificate system-trusted from **Settings → Protection → Certificates**: upload or paste PEM, DER, CRT / CER, P7B / P7C, P12 / PFX or an Android `<hash>.0` file, or switch on **Trust user certificates** to trust everything installed in Android Settings. No other module needed.
- Other CA certificates you installed stay untouched; disable and uninstall remove only what IHateAds added.
- Want DNS only? Switch off the Root CA (see the [FAQ](#faq)).

---

## Compare

IHateAds does all eight, free under MIT. Here is how a hosts-file blocker, a VPN-based app and Private DNS compare.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset=".github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset=".github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset=".github/assets/design/compare-wide-light.svg">
  <img src=".github/assets/design/compare-light.svg" width="100%" alt="Comparison chart: IHateAds has all eight capabilities. AdAway, AdGuard and Private DNS each miss several or have a catch. The full table is in the text version below.">
</picture>

| Capability | IHateAds | AdAway (hosts, root) | AdGuard (Android app) | Private DNS (built in) |
| :--- | :---: | :---: | :---: | :---: |
| Install & update without a reboot | ✅ Yes, about 2 s | ⚠️ May need a reboot | ✅ Yes | ✅ Yes |
| Leaves the VPN slot free | ✅ Yes | ✅ Yes | ⚠️ Depends on mode; root proxy mode avoids the VPN | ✅ Yes |
| Ad, tracker & pop-up blocking for hotspot devices | ✅ Yes, plus most cookie banners | ⚠️ Partial | ❌ No | ❌ No |
| In-page cosmetic, cookie & YouTube filtering | ✅ Yes | ❌ No | ✅ Yes, paid | ❌ No |
| Per-app Wi-Fi / Mobile firewall | ✅ Yes | ❌ No | ✅ Yes, paid | ❌ No |
| Live per-app DNS log, 1-tap allow/block | ✅ Yes | ❌ No | ✅ Yes | ⚠️ No app ID |
| Root WireGuard, proxy & DPI bypass | ✅ Yes | ❌ No | ❌ No | ❌ No |
| Open source & free | ✅ Yes, MIT | ✅ Yes | ❌ No | ⚠️ Hosted service |

<sub>AdAway = hosts-file blocking in root mode · AdGuard = the Android app · Private DNS = Android's built-in setting. Comparison reflects IHateAds v1.0.186 (January 2027); other apps' behaviour may differ by version.</sub>

<details>
<summary><b>In one line each</b></summary>

- **vs AdAway (root):** no reboot to install or update, ad, tracker and pop-up blocking for hotspot devices, plus HTTPS cosmetic filtering, a per-app firewall and a live per-app DNS log.
- **vs AdGuard (app):** the per-app firewall and in-page HTTPS filtering are free and open source here (paid in AdGuard), plus ad, tracker and pop-up blocking for hotspot devices and root WireGuard.
- **vs Private DNS:** blocks per app with an app-labeled log, filters inside pages and adds a firewall and blocking for hotspot devices.

</details>

---

## WebUI

Four distinct designs, not just accent colors, switched in one tap under **Settings → Appearance**. AMOLED-friendly, in **16 languages** with full RTL.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/screens/home-dark.webp"><img src=".github/assets/screens/home-light.webp" width="24%" alt="Home: protection status, share of blocked lookups and the last 24 hours"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/screens/filters-dark.webp"><img src=".github/assets/screens/filters-light.webp" width="24%" alt="Filter Lists: DNS lists with rule counts and last update"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/screens/logs-dark.webp"><img src=".github/assets/screens/logs-light.webp" width="24%" alt="Live DNS log: each lookup with its app, blocked or allowed, and a one-tap Allow or Block"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/screens/settings-dark.webp"><img src=".github/assets/screens/settings-light.webp" width="24%" alt="Settings: DNS server, HTTPS filtering, certificates and privacy"></picture>
</div>

<div align="center"><sub>Home · Filter Lists · Live Query Logs · Settings, in the Swiss OLED theme (light or dark, like your GitHub theme). Sample data.</sub></div>

<div align="center"><img src=".github/assets/design/themes.svg" width="640" alt="The four WebUI themes as color swatches: Spatial Glass, Swiss OLED, Material Expressive and Aurora Alive."></div>

<sub>Swatches use each theme's own colors from the WebUI. Tabs: <b>Home</b> · <b>Filters</b> · <b>Apps</b> · <b>Logs</b> · <b>Settings</b></sub>

<details>
<summary><b>The 4 themes and 16 languages</b></summary>

- **Spatial Glass**: split hero card, translucent glass surfaces, floating pill dock.
- **Swiss OLED** (default): light or pure `#000` dark (follows your phone by default, or pick **Light** / **Dark**), with an animated protection dial, interactive hourly charts, Home shortcuts for your favourite settings and settings that open as floating popups.
- **Material Expressive**: Material 3 tonal containers with a shape-morphing power button.
- **Aurora Alive**: animated ambient hero with orbital status chips.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

---

<a id="configuration--cli"></a>
## Configuration & CLI

Most settings are managed in the WebUI — for example **Filters** (DNS lists, web filter lists, custom rules and URLs), **Site Scripts (UserScripts)**, **Apps → Firewall / Bypass / VPN** and **Settings → Advanced settings**. Settings live in `/data/adb/ihateads/config.json`; downloaded lists and CA data live in the same data directory.

**WireGuard profile:** put your kernel WireGuard config at `/data/adb/ihateads/wg0.conf` (standard `key = value` format; `Address` is required, `MTU` and `Endpoint` are read from it). Split tunneling, Work Profile and Clone App support are configured in the WebUI under **WireGuard, proxy and firewall**.

**DNS-only opt-out (no Root CA):** turn off **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System**, which sets `"system_ca_trust": false` in `config.json`:

```json
{
  "system_ca_trust": false
}
```

To opt out before the first start, create `/data/adb/ihateads/disable_ca` (for example `su -c 'touch /data/adb/ihateads/disable_ca'`). HTTPS filtering pauses; DNS filtering, firewall, hotspot and WireGuard keep working. See the [FAQ](#faq) for details.

**Daemon CLI** (run as root from `/data/adb/modules/ihateads/bin/ihateadsd`):

```bash
su -c '/data/adb/modules/ihateads/bin/ihateadsd --health'        # probe API + DNS; exit 0 = answering, 1 = unresponsive
su -c '/data/adb/modules/ihateads/bin/ihateadsd --update-lists'  # re-download all enabled filter lists
su -c '/data/adb/modules/ihateads/bin/ihateadsd --wake-api'      # open the WebUI port (closes again when unused)
su -c '/data/adb/modules/ihateads/bin/ihateadsd -V'              # print version
```

`--help` prints the full usage, plus environment overrides `IHATEADS_CONFIG` (default `/data/adb/ihateads/config.json`), `IHATEADS_DATA_DIR` and `IHATEADS_WEBROOT`.

---

## Under the hood

One Rust binary (`ihateadsd`) sits behind iptables / ip6tables rules, so it never needs Android's VPN slot. A watchdog (`supervise.sh`) fails open if it ever stops.

<details>
<summary><b>Architecture diagram</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/design/arch-dark.svg">
  <img src=".github/assets/design/arch-light.svg" width="480" alt="Apps and hotspot devices go through iptables rules (no VPN slot) to the ihateadsd Rust daemon, which runs DNS (DoH/DoT), HTTPS filtering for opt-in apps and WireGuard/proxy, giving clean internet. A watchdog fails open if the daemon stops.">
</picture>

</details>

<details>
<summary><b>Security and building from source</b></summary>

- Written in memory-safe **Rust**, with 290+ automated Rust tests plus JS and shell tests, and **4-ABI GitHub Actions CI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Every release publishes an **Ed25519-signed `SHA256SUMS.txt`**, which the in-app updater checks before installing.
- Logs stay in RAM only. Settings live in `/data/adb/ihateads/` and are backed up automatically on uninstall.
- CA removal is non-destructive: other CA certificates you installed stay on disable or uninstall.

The universal ZIP is built from this repository (Rust daemon in `src/`, scripts and WebUI in `module/`). The canonical recipe is [`.github/workflows/release.yml`](.github/workflows/release.yml); locally:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` packages a single-arch arm64 ZIP from `target/release/ihateadsd`, whereas releases ship the 4-ABI universal ZIP.

</details>

---

## FAQ

<details>
<summary><b>Will it ever cut my internet?</b></summary>

No. A watchdog (`supervise.sh`) watches the daemon and fails open if anything stops: the redirect rules clear and your internet keeps working normally. (If you deliberately turn on the Kill Switch, it blocks traffic by design when the tunnel is down.)

</details>

<details>
<summary><b>Will banking apps, games, CAPTCHAs or video calls break?</b></summary>

No. Banking, payment, government and CAPTCHA domains are never intercepted. Video calls (Google Meet, Discord, WhatsApp Web) work with Privacy Shield on. Add games to **Gaming Bypass**, or put any app on the **Bypass** list to leave its traffic unfiltered.

</details>

<details>
<summary><b>I use Private DNS or another VPN app. Do they work together?</b></summary>

Yes. IHateAds never takes Android's VPN slot, so any VPN app runs alongside it.

- If Private DNS is set to a custom hostname, Android bypasses local DNS (the internet still works); set Private DNS to **Off** or **Automatic** for full DNS ad blocking.
- Lookups of apps that use another VPN app go to that VPN's DNS server by default; to filter them too, turn on **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** ([#34](https://github.com/ash-iir/ihateads/issues/34)). The switch covers the system DNS of apps inside the tunnel.
- A VPN app with its own DNS resolver (for example fake-IP) answers those lookups itself; to filter them, set that app's upstream DNS to `127.0.0.1:15353` (open to VPN apps while the switch is on; the lookups are logged under the VPN app) ([#36](https://github.com/ash-iir/ihateads/issues/36)).
- If a VPN app takes long to connect, add it under **Apps → Bypass / VPN**: its own DNS lookups then go straight to the network.

</details>

<details>
<summary><b>Does it block ads on devices connected to my hotspot?</b></summary>

Yes. Laptops, tablets and smart TVs on your hotspot get ads, trackers, pop-up ads and most cookie banners blocked at the network level, with nothing to install on them, plus IPv4 + IPv6 MSS clamping and fast Dual-SIM switch recovery.

- In-page cleanup, such as hiding empty ad slots and filtering YouTube, is for apps on the phone itself.
- Devices with their own hard-coded "Secure DNS" skip the phone's DNS.

</details>

<details>
<summary><b>Does it work on Android 14–17+? What about my other CA certificates?</b></summary>

Yes. It handles both Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) and the user CA store (for the Chrome 158+ Root Store) with no reboot. Other CA certificates you installed stay untouched when IHateAds installs, updates, disables or uninstalls.

</details>

<details>
<summary><b>Can apps trust my own CA certificate (for a debugging proxy, a home server or work)?</b></summary>

Yes, with no extra module. Open **Settings → Protection → Certificates**:

- **IHateAds certificate** (top card): its name and whether it is installed in the **System store** and in **Android Settings (User)**. **Export .crt** saves it as a file you can install yourself in Android Settings → Security → Encryption & credentials → Install a certificate → CA certificate. **Export system file** saves the same certificate as the `<hash>.0` file the module places in the system store. Neither file includes any other certificate.
- **Certificates in Android Settings**: every CA installed there, the IHateAds certificate marked **IHateAds**. The switch also trusts them in every app (all users and work profiles), and follows when you add or remove one there.
- **Your certificates → Add certificate**: upload or paste PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (asks for its password) or Android `<hash>.0` file. IHateAds checks it, shows its subject, issuer, expiry and SHA-256 fingerprint, and puts it into the system store (Conscrypt APEX on Android 14+, `/system/etc/security/cacerts` before) with no reboot. A certificate that is not marked as a CA gets a warning, and you decide.

Only add certificates you trust: a trusted CA can read the HTTPS traffic it is used for. Removing a certificate, switching the setting off, disabling or uninstalling IHateAds takes out only what IHateAds added; your certificates in Android Settings are never changed.

</details>

<details>
<summary><b>I only want DNS filtering. Can I skip the Root CA?</b></summary>

Yes. Turn off **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (config key `"system_ca_trust": false`). IHateAds then never injects its CA into the system, Conscrypt or user stores, mounts no `tmpfs` and leaves Certificate Transparency alone, at boot and after updates.

- Turning it off live removes what IHateAds added (other modules' CAs stay). HTTPS filtering pauses; DNS filtering, firewall, hotspot and WireGuard keep working.
- To opt out before the first start, create the file `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>Is it on KernelSU Modules or MMRL?</b></summary>

The module is repo-ready (Magisk `META-INF` installer, `module.yaml` validated against the KernelSU Modules schema, immutable releases) and submitted to the [Magisk Modules Alt-Repo (MMRL)](https://github.com/Magisk-Modules-Alt-Repo) ([submission #891](https://github.com/Magisk-Modules-Alt-Repo/submission/issues/891)) and Magisk Hub; the official [KernelSU Modules](https://modules.kernelsu.org) catalog is planned ([#18](https://github.com/ash-iir/ihateads/issues/18)). Until it appears in your manager's catalog, install the ZIP from [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

---

## Troubleshooting

- **A site or app breaks.** In **Logs**, find the blocked entry and tap **Allow**. If one site breaks in a filtered browser, add it to **Settings → Protection → HTTPS Filtering & Bypass → Bypassed Domains**. If an app breaks after you turned on HTTPS filtering for it, switch it off under **Apps → HTTPS** and tap **Save Apps**; to leave an app fully unfiltered, add it under **Apps → Bypass / VPN**.
- **Ads still show.** Check that protection is on (**Home**) and tap the module's **Action** button to update the filter lists. If Android's Private DNS is set to a hostname, set it to **Off** or **Automatic**.
- **No WebUI button on Magisk.** Tap the module's **Action** button: it updates the lists and opens the WebUI in your browser. KsuWebUI and MMRL work too. You can also wake the WebUI port with `ihateadsd --wake-api` and open `http://127.0.0.1:15380`; if the WebUI says it is locked, open it again from the root manager.
- **Check daemon health from a root shell.** Run `ihateadsd --health` (exit 0 = API + DNS answering, 1 = unresponsive) and `ihateadsd --update-lists` to refresh lists; see [Configuration & CLI](#configuration--cli).
- **DNS blocking only.** Turn off **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System**: no certificate is installed and HTTPS filtering pauses (see the [FAQ](#faq)).
- **Logs.** IHateAds writes no log file; logs stay in RAM. **Logs** shows every lookup with its app. For a page problem, **Settings → Advanced settings → Debug** records the filtered requests (**Save HAR file** puts the file in the **Download** folder) and a per-page log.
- **Report a problem.** [Open a bug report](https://github.com/ash-iir/ihateads/issues/new/choose) with your phone, Android version, root manager and IHateAds version. A HAR file or a screenshot of **Logs** helps; remove anything personal first. Switching protection off keeps the internet working while you wait.

---

## Uninstall

Remove IHateAds in your root manager (**Modules**). The cleanup runs when the manager removes the module; on most managers the full removal takes effect at the next reboot (install and updates remain zero-reboot).

**Removed:**
- the redirect and firewall rules (iptables / ip6tables), the WireGuard interface and its routes;
- the IHateAds Root CA and the CA certificates you added through IHateAds, from the system and user stores (other CA certificates stay); Certificate Transparency goes back to the default;
- the data folder `/data/adb/ihateads/` (settings, downloaded lists, stats).

**Kept:**
- one backup, `/data/adb/ihateads-backup-<date>.tar.gz` (root only): settings and custom rules, WireGuard profiles (with their keys), userscripts, your own CA certificates and the IHateAds Root CA. Installing IHateAds again restores it on the first start. Only the newest backup is kept, and one older than 30 days is deleted instead of restored.
- if that backup cannot be written, your settings stay in `/data/adb/ihateads/` (only lists and runtime files are deleted).

To remove everything, also delete the backup: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

---

<a id="contributing--community"></a>
## Contributing & community

- **Source & build:** Rust daemon in `src/`, scripts and WebUI in `module/`; canonical build recipe in [`.github/workflows/release.yml`](.github/workflows/release.yml) and [Building from source](#under-the-hood).
- **Issues & suggestions:** [bug report](https://github.com/ash-iir/ihateads/issues/new/choose) · [feature request](https://github.com/ash-iir/ihateads/issues/new?template=feature_request.yml) · [all issues](https://github.com/ash-iir/ihateads/issues).
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) · [latest release notes](changelog-latest.md).
- **Community:** [XDA thread](https://xdaforums.com/t/module-root-ihateads-rust-dns-https-adblocker-per-app-firewall-wireguard-kernelsu-apatch-magisk.4810771).
- **License:** [MIT](LICENSE).

---

<div align="center"><sub>Built with Rust · <a href="LICENSE">MIT</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="https://github.com/ash-iir/ihateads/issues">Report an issue</a><br>If IHateAds made your phone cleaner, a ⭐ helps others find it.</sub></div>
