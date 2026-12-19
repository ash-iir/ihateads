<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/design/hero-dark.svg">
  <img src=".github/assets/design/hero-light.svg" width="100%" alt="IHateAds: root ad blocker for Android. No reboot, no VPN slot, ad blocking on your hotspot too.">
</picture>

<p><b>The Android ad blocker that's more than a hosts file.</b><br>
A root module for KernelSU, Magisk and APatch: DNS and in-page HTTPS filtering, a per-app firewall and hotspot ad blocking in one Rust daemon. Your VPN slot stays free.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src=".github/assets/design/cta-download.svg" width="300" alt="Download the latest IHateAds ZIP"></a>

<sub>One ZIP for every phone · Android 10–17+ · signed, verified updates · <a href="https://github.com/ash-iir/ihateads/releases">all releases</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=047857&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-4f46e5?style=flat)](LICENSE)

[Install](#install) · [Features](#features) · [Compare](#compare) · [FAQ](#faq)

</div>

## <a name="-1-click-install-zero-reboot"></a>Install

Needs a rooted phone on **Android 10–17+** with **KernelSU**, **APatch** or **Magisk**.

1. Download `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) from [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. In your root manager, open **Modules → Install from storage** and pick the ZIP.
3. Done. Protection starts in about 2 seconds, with **no reboot**.

**Open the WebUI:** tap **WebUI** next to IHateAds in KernelSU or APatch. On Magisk, use KsuWebUI or MMRL.

**Update:** tap **Update** in the WebUI, or flash the new ZIP. Every update is Ed25519 + SHA-256 verified and applies live, with no reboot.

## <a name="-1-click-experience--everything-in-one-tap"></a>Features

<p><a href="#all-features"><img src=".github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Ads blocked everywhere.</b> Every app on your phone, plus laptops and TVs on your hotspot.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Clean web and YouTube.</b> Removes YouTube ads, cookie banners, popups and anti-adblock walls.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Tap to hide anything.</b> Pick a stubborn banner in the page and it's gone for good.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>See what every app contacts.</b> Live per-app DNS log with one-tap allow or block, plus a per-app firewall.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard without the VPN slot.</b> Kernel WireGuard, proxies and a Kill Switch; other VPN apps still work.</p>

<p><a href="#all-features"><img src=".github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Fails open, never locks you out.</b> If anything stops, the rules clear; logs stay in RAM.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/design/hotspot-dark.svg">
  <img src=".github/assets/design/hotspot-light.svg" width="640" alt="Your phone shares its hotspot with a TV, a laptop and a tablet. IHateAds blocks ads by DNS on the way to each one, with nothing to install on them.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>All features</b></summary>

**Encrypted DNS engine (DoH / DoT / IPv6)**
- LRU cache with DoH and DoT connection pooling, flushed automatically on Wi-Fi / Mobile / Dual-SIM switches.
- 4 block modes: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Built-in DNS Speed Test, DNS Leak Test, DNS Rebinding Protection and optional SafeSearch (Google, YouTube, Bing, DuckDuckGo).
- Curated lists from HaGeZi, OISD, AdGuard, StevenBlack, EasyList and Brave Shields, refreshed every 24 h.

**Selective HTTPS filtering**
- Runs only on the browsers and apps you choose (Chrome, DuckDuckGo and Brave set up automatically; Firefox/Gecko excluded by default). Banking, payments, video streams and downloads always pass straight through.
- Strips YouTube mobile pre-roll and mid-roll ad metadata, cookie consent banners, anti-adblock walls and empty ad containers.
- In-page element picker: tap a banner to hide it for good.
- Supports AdGuard Extra, AdGuard Popup Blocker, AdGuard Disable AMP and your own UserScripts.
- Leaves CAPTCHAs (Cloudflare Turnstile, hCaptcha, reCAPTCHA), login/OAuth dialogs and search bars alone.

**Privacy Shield**
- Strips tracking parameters (`utm_*`, `fbclid`, `gclid`, `si` and more) before requests leave your phone.
- Blocks WebRTC local IP leaks while Google Meet, Discord and WhatsApp Web calls keep working.
- Sends Global Privacy Control (GPC) headers and masks battery fingerprinting.

**WireGuard, proxy and firewall**
- Kernel WireGuard (`wg0.conf`), SOCKS5 and HTTP proxy profiles with a strict IPv4 + IPv6 Kill Switch, without Android's VPN slot.
- Scan Live finds working public proxies and swaps out one that goes offline.
- Include/exclude split tunneling with Work Profile and Clone App support.
- Per-app firewall (Wi-Fi / Mobile / Both), Gaming Bypass and a full App Bypass list. SNI/DPI bypass rules per domain or app.

**5G and Dual-SIM hotspot**
- Fast recovery after a network or SIM switch flushes stale sockets and DNS automatically.
- IPv4 + IPv6 MSS clamping, so hotspot video streaming does not stall.

**CA trust that plays nicely**
- Zero-reboot CA trust for Conscrypt APEX and the user CA store, with Certificate Transparency handled.
- Coexists with TrustAnyCert, ProxyPin and other custom CAs; disable and uninstall remove only IHateAds's own certificate.
- Want DNS only? Switch off the Root CA (see the [FAQ](#faq)).

</details>

## <a name="-how-ihateads-compares"></a>Compare

IHateAds does all eight, free under MIT. How the others compare:

| Capability | AdAway · AdGuard · DNS |
| :--- | :---: |
| Zero-reboot install & update | ⚠️¹ · ✅ · ✅ |
| VPN slot stays free | ✅ · ⚠️² · ✅ |
| Hotspot ad blocking | ⚠️³ · ❌ · ❌ |
| In-page cosmetic, cookie & YouTube filtering | ❌ · ✅⁴ · ❌ |
| Per-app Wi-Fi / Mobile firewall | ❌ · ✅⁴ · ❌ |
| Live per-app DNS log, 1-tap allow/block | ❌ · ✅ · ⚠️⁵ |
| Root WireGuard, proxy & DPI bypass | ❌ · ❌ · ❌ |
| Open source & free | ✅ · ❌ · ⚠️⁶ |

<sub>¹ may need a reboot · ² depends on mode; root proxy mode avoids the VPN · ³ partial · ⁴ paid · ⁵ no app ID · ⁶ hosted service.<br>AdAway = hosts-file blocking in root mode · AdGuard = the Android app · DNS = Android's built-in Private DNS.</sub>

<details>
<summary><b>In one line each</b></summary>

- **vs AdAway (root):** no reboot to install or update, hotspot DNS ad blocking, plus HTTPS cosmetic filtering, a per-app firewall and a live per-app DNS log.
- **vs AdGuard (app):** the per-app firewall and in-page HTTPS filtering are free and open source here (paid in AdGuard), plus hotspot DNS ad blocking and root WireGuard.
- **vs Private DNS:** blocks per app with an app-labeled log, filters inside pages and adds a firewall and hotspot DNS ad blocking.

</details>

## <a name="-4-theme-amoled-webui--16-languages"></a><a name="-4-theme-amoled-webui-16-languages"></a>WebUI

Four distinct designs, not just accent colors, switched in one tap under **Settings → Appearance**. AMOLED-friendly, in **16 languages** with full RTL.

<div align="center"><img src=".github/assets/design/themes.svg" width="640" alt="The four WebUI themes as color swatches: Spatial Glass, Swiss OLED, Material Expressive and Aurora Alive."></div>

<sub>Swatches use each theme's own colors from the WebUI. Tabs: <b>Dashboard</b> · <b>Filters</b> · <b>HTTPS</b> · <b>Logs</b> · <b>Settings</b></sub>

<details>
<summary><b>The 4 themes and 16 languages</b></summary>

- **Spatial Glass** (default): split hero card, translucent glass surfaces, floating pill dock.
- **Swiss OLED**: pure `#000` tactical power bar, monospace telemetry, crisp top-border tabs.
- **Material Expressive**: Material 3 tonal containers with a shape-morphing power button.
- **Aurora Alive**: animated ambient hero with orbital status chips.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="️-how-it-works"></a><a id="️-how-it-works"></a>Under the hood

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
- CA removal is non-destructive: TrustAnyCert, ProxyPin and other user certificates stay on disable or uninstall.

The module ZIP is built only from this repository (Rust daemon in `src/`, scripts and WebUI in `module/`). The canonical recipe is [`.github/workflows/release.yml`](.github/workflows/release.yml); locally:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` packages a single-arch arm64 ZIP from `target/release/ihateadsd`.

</details>

## <a name="-faq"></a>FAQ

<details>
<summary><b>Will it ever cut my internet?</b></summary>

No. A watchdog (`supervise.sh`) watches the daemon and fails open if anything stops: the redirect rules clear and your internet keeps working normally.

</details>

<details>
<summary><b>Will banking apps, games, CAPTCHAs or video calls break?</b></summary>

No. Banking, payment, government and CAPTCHA domains are never intercepted. Video calls (Google Meet, Discord, WhatsApp Web) work with Privacy Shield on. Add games to **Gaming Bypass**, or put any app on the **Bypass** list to leave its traffic unfiltered.

</details>

<details>
<summary><b>I use Private DNS or another VPN app. Do they work together?</b></summary>

Yes. IHateAds never takes Android's VPN slot, so any VPN app runs alongside it. If Private DNS is set to a custom hostname, Android bypasses local DNS (the internet still works); set Private DNS to **Off** or **Automatic** for full DNS ad blocking.

</details>

<details>
<summary><b>Does it block ads on devices connected to my hotspot?</b></summary>

Yes. Laptops, tablets and smart TVs on your hotspot use IHateAds for DNS blocking with nothing to install on them, with IPv4 + IPv6 MSS clamping and fast Dual-SIM switch recovery. In-page HTTPS filtering applies only to apps on the phone itself, and devices that use their own hard-coded "Secure DNS" bypass the phone's DNS.

</details>

<details>
<summary><b>Does it work on Android 14–17+? What about TrustAnyCert or ProxyPin?</b></summary>

Yes. It handles both Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) and the user CA store (for the Chrome 158+ Root Store) with no reboot. **TrustAnyCert**, **ProxyPin** and other user certificates stay untouched when IHateAds installs, updates, disables or uninstalls.

</details>

<details>
<summary><b>I only want DNS filtering. Can I skip the Root CA?</b></summary>

Yes. Turn off **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (config key `"system_ca_trust": false`). IHateAds then never injects its CA into the system, Conscrypt or user stores, mounts no `tmpfs` and leaves Certificate Transparency alone, at boot and after updates. Turning it off live removes what IHateAds added (other modules' CAs stay). HTTPS filtering pauses; DNS filtering, firewall, hotspot and WireGuard keep working. To opt out before the first start, create the file `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>Is it on KernelSU Modules or MMRL?</b></summary>

Not yet. Listing in the [KernelSU Modules](https://modules.kernelsu.org) catalog and the [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (browsable in MMRL) is planned ([#18](https://github.com/ash-iir/ihateads/issues/18)). Until then, install the ZIP from [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

<details>
<summary><b>Something isn't working. What should I try?</b></summary>

1. Open the WebUI and check that protection is **On**.
2. Tap the module's **Action** button to refresh the filter lists.
3. Still stuck? Switch protection **Off** (the internet keeps working) and [open an issue](https://github.com/ash-iir/ihateads/issues) with your phone model, Android version and root manager.

</details>

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Built with Rust · <a href="LICENSE">MIT</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="https://github.com/ash-iir/ihateads/issues">Report an issue</a><br>If IHateAds made your phone cleaner, a ⭐ helps others find it.</sub></div>
