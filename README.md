<div align="center">

<img src=".github/assets/banner.svg" alt="IHateAds — Zero-reboot Rust AdBlocker & Privacy Suite for rooted Android" width="100%">

<br/>

[![Release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=for-the-badge&color=10b981&label=Latest)](https://github.com/ash-iir/ihateads/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=for-the-badge&color=06b6d4&label=Downloads)](https://github.com/ash-iir/ihateads/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/ash-iir/ihateads/release.yml?style=for-the-badge&label=4-ABI%20CI&color=22c55e)](https://github.com/ash-iir/ihateads/actions)
[![Android](https://img.shields.io/badge/Android-10–17+-3ddc84?style=for-the-badge&logo=android&logoColor=white)](#-1-click-install-zero-reboot)
[![Rust](https://img.shields.io/badge/Rust-~15–35_MB_RAM-f97316?style=for-the-badge&logo=rust&logoColor=white)](#%EF%B8%8F-how-it-works)
[![License](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](LICENSE)

<h3>The all-in-one, zero-reboot Rust AdBlocker, Firewall &amp; Privacy Suite for rooted Android.</h3>

<p>
  <b>Flash once. Works in ~2 seconds. Zero reboot. Free VPN slot. Blocks ads on your phone <i>and</i> your hotspot.</b>
</p>

<br/>

<a href="https://github.com/ash-iir/ihateads/releases/latest">
  <img src="https://img.shields.io/badge/⬇%20%20Download%20Universal%20ZIP%20(v1.0.121)-10b981?style=for-the-badge&logoColor=white" alt="Download the latest universal ZIP" height="44">
</a>

<br/>
<sub>One universal ZIP for all ABIs (<code>arm64-v8a</code> · <code>armeabi-v7a</code> · <code>x86_64</code> · <code>x86</code>) · <b>KernelSU</b>, <b>APatch</b> &amp; <b>Magisk</b> · Ed25519 verified</sub>

<br/><br/>

[⚡ 1-Click Install](#-1-click-install-zero-reboot) ·
[✨ Why Users Love It](#-1-click-experience--everything-in-one-tap) ·
[📊 Comparison](#-how-ihateads-compares) ·
[🎨 4-Theme WebUI](#-4-theme-amoled-webui-16-languages) ·
[🏗️ Architecture](#%EF%B8%8F-how-it-works) ·
[❓ FAQ](#-faq) ·
[📜 Changelog](CHANGELOG.md)

</div>

---

> **TL;DR:** **IHateAds** is a lightweight, open-source Rust root module (`~15–35 MB` RAM) for **Android 10–17+** that combines **420k+ rule DoH/DoT DNS ad blocking**, **per-app HTTPS cosmetic/cookie/YouTube filtering**, **hotspot ad blocking** (for connected laptops, tablets & TVs), a **per-app Wi-Fi/Mobile firewall**, **SNI/DPI bypass**, and **kernel WireGuard + live proxy scanner** — all without touching Android's VPN slot and without ever needing a reboot.

---

## ⚡ 1-Click Install (Zero Reboot)

**Requirements:** Rooted Android **10–17+** with **KernelSU**, **APatch**, or **Magisk**.

| Step | Action |
| :---: | :--- |
| **1** | Download **`ihateads-…-universal.zip`** from [**Releases**](https://github.com/ash-iir/ihateads/releases/latest). |
| **2** | Open **KernelSU / APatch / Magisk** → **Modules** → **Install from storage** → select the ZIP. |
| **3** | **Done (~2 seconds).** Protection, CA trust, and 420k+ rules activate automatically — **no reboot needed**. |

- **Open WebUI (1 tap):** Tap **WebUI** next to IHateAds in **KernelSU** or **APatch** (on Magisk, use **KsuWebUI** or **MMRL**).
- **1-Click Updates:** Tap **Update** inside the WebUI (or flash in your root manager). Every update is **Ed25519 + SHA-256 verified** and applies live with **zero reboot**.
- **Module repositories:** listing in the [KernelSU Modules](https://modules.kernelsu.org) catalog and the [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (browsable in MMRL) is planned ([#18](https://github.com/ash-iir/ihateads/issues/18)). Until then, install the ZIP from Releases as above.

---

## ✨ 1-Click Experience — Everything in One Tap

Designed to feel effortless out of the box, with power-user depth whenever you want it:

| Feature | What you get in 1 tap |
| :--- | :--- |
| 🛡️ **System-Wide + Hotspot Ad Blocking** | Blocks ads, trackers & malware across **every app, browser, and device connected to your phone's hotspot** (laptops, tablets, smart TVs — zero setup on them). |
| ▶️ **Clean Web & YouTube Mobile** | Strips **YouTube mobile ads** (instant playback, zero pre-roll spinner), **Brave Shields** cookie/popup/annoyance lists, **AdGuard** userscripts, anti-adblock walls, and empty ad boxes. |
| 👆 **In-Page Element Picker** | Tap any stubborn banner or widget right inside your browser to hide it permanently. |
| 🔥 **Per-App Firewall & Live DNS Inspector** | Tap any app on the Dashboard to inspect every domain it contacts (allowed & blocked) and **allow/block globally or per-app in 1 tap**, or cut Wi-Fi / Mobile data per app. |
| 🔐 **Root WireGuard + Live Proxy Scanner** | Built-in kernel WireGuard, SOCKS5/HTTP proxy, and **Kill Switch** — **your Android VPN slot stays 100% free** for any other VPN app. **Scan Live** finds working proxies and auto-replaces dead ones. |
| 🚀 **5G & Dual-SIM Hotspot Ready** | Instant 2-second network/SIM-switch recovery flushes stale sockets/DNS automatically, with IPv4 + IPv6 MSS clamping so hotspot video streaming never stalls. |
| 🤝 **Android 10–17+ & TrustAnyCert Friendly** | Automatic zero-reboot Dual-Store CA trust (Conscrypt APEX + User CA store + CT handling) that **coexists cleanly with TrustAnyCert, ProxyPin, and other custom CAs** — non-destructive disable & uninstall. |
| 🛟 **Fail-Open Watchdog & Zero Disk Wear** | If anything ever stops, rules clear automatically so your internet **never breaks**. Logs live **100% in RAM** (never written to flash). |

---

## 📊 How IHateAds Compares

| Capability | **IHateAds (Rust)** | AdAway (Root) | AdGuard (App) | Private DNS |
| :--- | :---: | :---: | :---: | :---: |
| **Zero-Reboot Install & Update** | ✅ (~2s) | ❌ (reboot) | ✅ | ✅ |
| **Android VPN Slot Stays Free** | ✅ | ✅ | ❌ (uses VPN) | ✅ |
| **Hotspot Ad Blocking (Laptops / TVs)** | ✅ | ⚠️ Partial | ❌ | ❌ |
| **In-Page Cosmetic, Cookie & YouTube Filtering** | ✅ | ❌ | ✅ (paid) | ❌ |
| **Per-App Wi-Fi / Mobile Firewall** | ✅ | ❌ | ✅ (paid) | ❌ |
| **Live Per-App DNS Log & 1-Tap Allow/Block** | ✅ | ❌ | ✅ | ⚠️ No app ID |
| **Built-in Root WireGuard, Proxy & DPI Bypass** | ✅ | ❌ | ❌ | ❌ |
| **Memory Usage** | **~15–35 MB** | ~20 MB | ~150–300 MB | 0 MB |
| **100% Open Source & Free** | ✅ (MIT) | ✅ | ❌ | ⚠️ Hosted |

---

## 🎨 4-Theme AMOLED WebUI · 16 Languages

Switch the entire layout and aesthetic in **1 tap** under **Settings → Appearance** — not just accent colors, four genuinely distinct UI designs:

| Theme | Style |
| :--- | :--- |
| **Spatial Glass** *(Default)* | Split horizontal hero card, translucent glass surfaces, floating detached pill dock. |
| **Swiss OLED** | Pure `#000` hardware tactical power bar, monospace telemetry, crisp top-border tabs. |
| **Material Expressive** | Material 3 tonal containers with shape-morphing squircle/circle power action button. |
| **Aurora Alive** | Animated ambient radial hero with smooth orbital status chips. |

- **5 focused tabs:** **Dashboard** · **Filters** · **HTTPS** · **Logs** · **Settings**
- **16 built-in languages** (auto-detected, full RTL support): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

---

## 🏗️ How It Works

```mermaid
flowchart LR
    A["Apps & Hotspot Devices"] --> B["iptables / ip6tables\n(Zero VPN Slot)"]
    B --> C["ihateadsd (Rust)\n~15–35 MB RAM"]
    C --> D["DNS Engine\nDoH / DoT · 420k+ Rules"]
    C --> E["HTTPS MITM (Opt-In Apps)\nBrave Shields · YouTube · Picker"]
    C --> F["Root WireGuard / Proxy\nKill Switch · DPI Bypass"]
    D & E & F --> G["Clean Internet"]
    W["Watchdog (supervise.sh)"] -. "Fail-Open Safety" .-> B
```

---

## 🧬 Deep Dive: Power Features

<details>
<summary><b>🌐 Encrypted DNS Engine (DoH / DoT / IPv6)</b></summary>
<br>

- Sub-millisecond LRU cache with DoH & DoT connection pooling and automatic flush on Wi-Fi/Mobile/Dual-SIM switches.
- 4 block modes: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Built-in **DNS Speed Test**, **DNS Leak Test**, **DNS Rebinding Protection**, and optional **SafeSearch** (Google, YouTube, Bing, DuckDuckGo).
- Curated filter lists from **HaGeZi**, **OISD**, **AdGuard**, **StevenBlack**, **EasyList**, and **Brave Shields** (auto-refreshed every 24 h).
</details>

<details>
<summary><b>🔓 Selective HTTPS Filtering & Browser Shields</b></summary>
<br>

- Runs **only on browsers/apps you choose** (Chrome, DuckDuckGo, Brave auto-configured; Firefox/Gecko safely excluded by default; banking, payments, video streams & downloads always pass straight through).
- Strips YouTube mobile pre-roll/mid-roll ad metadata (`yt-ad-prune`), cookie consent banners, anti-adblock walls, and empty ad containers.
- Supports official **AdGuard Extra**, **AdGuard Popup Blocker**, **AdGuard Disable AMP**, plus your own custom UserScripts.
- Protects CAPTCHAs (Cloudflare Turnstile, hCaptcha, reCAPTCHA), login/OAuth dialogs, and search bars from false positives.
</details>

<details>
<summary><b>🕵️ Privacy Shield & Tracking Protection</b></summary>
<br>

- Strips URL tracking parameters (`utm_*`, `fbclid`, `gclid`, `si`, etc.) before requests leave your device.
- Blocks WebRTC local IP leaks while keeping **Google Meet, Discord & WhatsApp Web** calls working.
- Sends **Global Privacy Control (GPC)** headers and masks battery fingerprinting.
</details>

<details>
<summary><b>🔐 Root WireGuard, Live Proxy Scanner & Firewall</b></summary>
<br>

- Kernel-level **WireGuard** (`wg0.conf`), **SOCKS5**, and **HTTP proxy** profiles with strict IPv4 + IPv6 **Kill Switch** — without using Android's VPN slot.
- **Scan Live** discovers fast working public proxies in real time and auto-rotates if one goes offline.
- Include/exclude split-tunneling with **Work Profile & Clone App** multi-user UID support.
- **Per-App Firewall** (Wi-Fi / Mobile / Both), **Gaming Bypass**, and full **App Bypass** list.
</details>

<details>
<summary><b>🔒 Security, Build Integrity & Clean Uninstall</b></summary>
<br>

- Written in memory-safe **Rust** with **267+ automated tests** and **4-ABI GitHub Actions CI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Every release publishes **Ed25519-signed `SHA256SUMS.txt`** verified by the in-app updater before installation.
- Logs stay **strictly in RAM** (zero disk writes). Settings live in `/data/adb/ihateads/` and are backed up automatically on uninstall.
- Non-destructive CA removal preserves **TrustAnyCert**, **ProxyPin**, and other user certificates on disable/uninstall.
</details>

<details>
<summary><b>🔧 Build from Source</b></summary>
<br>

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

---

## ❓ FAQ

<details>
<summary><b>Does it block ads on devices connected to my hotspot?</b></summary>
<br>
Yes. Laptops, tablets, and smart TVs on your hotspot automatically use IHateAds for DNS blocking with nothing to install on them. Includes IPv4 + IPv6 MSS clamping and instant Dual-SIM switch recovery so hotspot video streaming stays fast. <i>(Note: in-page HTTPS cosmetic filtering applies only to apps on the phone itself, and hotspot devices using their own hardcoded "Secure DNS" bypass phone DNS.)</i>
</details>

<details>
<summary><b>Will IHateAds ever cut my internet or drain battery?</b></summary>
<br>
No. It runs as a single tiny Rust binary (~15–35 MB RAM, near-zero idle CPU). A watchdog (<code>supervise.sh</code>) monitors it continuously and fails open if anything ever stops — your internet keeps working normally.
</details>

<details>
<summary><b>Does it work on Android 14, 15, 16, and 17+? What about TrustAnyCert / ProxyPin?</b></summary>
<br>
Yes. IHateAds automatically handles both Conscrypt APEX (<code>/apex/com.android.conscrypt/cacerts</code>) and the User CA store (for Chrome 158+ Root Store) with zero reboot, plus non-destructive CA coexistence so <b>TrustAnyCert</b>, <b>ProxyPin</b>, and other user certificates stay untouched when IHateAds installs, updates, disables, or uninstalls.
</details>

<details>
<summary><b>I only want DNS filtering. Can I stop IHateAds from installing its Root CA?</b></summary>
<br>
Yes. Turn off <b>Settings → Protection → HTTPS Filtering &amp; Bypass → Install Root CA in System</b> (config key <code>"system_ca_trust": false</code>). IHateAds then never injects its CA into the system / Conscrypt / user stores, mounts no <code>tmpfs</code> and leaves Certificate Transparency alone, at boot and after updates. Turning it off live removes what IHateAds added (other modules' CAs stay). HTTPS filtering pauses; DNS filtering, firewall, hotspot and WireGuard keep working. To opt out before the first start, create the file <code>/data/adb/ihateads/disable_ca</code>.
</details>

<details>
<summary><b>I use Private DNS or another VPN app. Do they work together?</b></summary>
<br>
Yes. IHateAds never occupies Android's VPN slot, so you can run any VPN app alongside it. If Android Private DNS is set to a custom hostname, Android bypasses local DNS (internet still works fine); set Private DNS to <b>Off</b> or <b>Automatic</b> for full DNS ad blocking.
</details>

<details>
<summary><b>Will banking apps, games, CAPTCHAs, or video calls break?</b></summary>
<br>
No. Banking, payment, government, and CAPTCHA domains are never intercepted. Video calls (Google Meet, Discord, WhatsApp Web) work with Privacy Shield enabled. Games can be added to <b>Gaming Bypass</b>, and any app can be placed on the <b>Bypass</b> list for 100% untouched traffic.
</details>

<details>
<summary><b>Something isn't working. What should I try?</b></summary>
<br>

1. Open the WebUI and confirm protection is **On**.
2. Tap the module's **Action** button to refresh filter lists.
3. Still stuck? Toggle protection **Off** in 1 tap (internet continues normally) and [open an issue](https://github.com/ash-iir/ihateads/issues) with your phone model, Android version, and root manager.
</details>

---

<div align="center">

### ⭐ If IHateAds made your Android cleaner and faster, give it a Star!

It helps more Android &amp; privacy users discover the project.

<br/>

<sub>Built with 🦀 Rust · <a href="LICENSE">MIT License</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="https://github.com/ash-iir/ihateads/issues">Report an Issue</a></sub>

</div>
