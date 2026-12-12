<div align="center">

<img src=".github/assets/banner.svg" alt="IHateAds — Rust DNS + HTTPS AdBlocker for rooted Android" width="100%">

<br>

[![Release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat-square&color=10b981&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/ash-iir/ihateads/release.yml?style=flat-square&label=4-ABI%20build)](https://github.com/ash-iir/ihateads/actions/workflows/release.yml)
[![Downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat-square&color=06b6d4)](https://github.com/ash-iir/ihateads/releases)
[![Stars](https://img.shields.io/github/stars/ash-iir/ihateads?style=flat-square&color=f59e0b)](https://github.com/ash-iir/ihateads/stargazers)
[![Android](https://img.shields.io/badge/Android-10–17-3ddc84?style=flat-square&logo=android&logoColor=white)](#-install-in-3-steps)
[![Rust](https://img.shields.io/badge/built%20with-Rust-dea584?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT-6366f1?style=flat-square)](LICENSE)

**Block ads system‑wide in every app — without a VPN app, without a reboot, and without eating your battery.**

<a href="https://github.com/ash-iir/ihateads/releases/latest">
  <img src="https://img.shields.io/badge/⬇%20%20Download%20Universal%20ZIP-10b981?style=for-the-badge&logoColor=white" alt="Download latest release" height="42">
</a>

<sub>One ZIP for <code>arm64-v8a</code> · <code>armeabi-v7a</code> · <code>x86_64</code> · <code>x86</code> — works on <b>KernelSU</b>, <b>APatch</b> and <b>Magisk</b></sub>

<br><br>

[Features](#-features) · [Advanced](#-advanced-features) · [Why IHateAds](#-why-ihateads) · [Install](#-install-in-3-steps) · [WebUI](#-the-webui) · [FAQ](#-faq) · [Changelog](CHANGELOG.md)

</div>

<br>

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 🛡️ System‑wide ad blocking
DNS + HTTPS filtering with **497k+ curated rules**, encrypted upstream DNS (**DoH / DoT**) and an automatic empty ad‑space cleaner.

</td>
<td width="50%" valign="top">

### ⚡ Zero reboot
Flashes in **under a second** and starts protecting immediately. Updates install the same way, with 1‑tap auto‑update from the WebUI.

</td>
</tr>
<tr>
<td valign="top">

### 🔐 Root VPN & proxy
Native kernel **WireGuard**, SOCKS5 and HTTP proxy with multi‑country profiles, Kill Switch and Include / Exclude app modes — while Android's VPN slot **stays free**.

</td>
<td valign="top">

### 🔥 Per‑app firewall
Block **Wi‑Fi**, **mobile data** or both for any app, with zero extra RAM. User / System / All app filters with real names and icons.

</td>
</tr>
<tr>
<td valign="top">

### 🧹 Browser shields & clean‑up scripts
Anti‑adblock bypass, popunder blocker, URL tracking stripper, WebRTC privacy shield, plus built‑in clean‑up scripts for YouTube, Reddit and social sites. Your own user scripts are kept.

</td>
<td valign="top">

### 🚀 Speed & ping boost
TCP BBR, TCP Fast Open, a **< 0.5 ms** stale‑while‑revalidate DNS cache and 4 blocking modes: `Null IP`, `NXDOMAIN`, `NODATA`, `REFUSED`.

</td>
</tr>
</table>

<br>

## 🧬 Advanced features

Everything below ships in the same ~38 MB daemon — no extra apps, no extra services. Tap a group to expand it.

<details open>
<summary><b>🌐 DNS engine</b> — fast, private and hard to bypass</summary>
<br>

| Feature | What it does |
| :--- | :--- |
| **Stale‑while‑revalidate cache** | Expired entries are served in **< 0.5 ms** while a fresh answer is fetched in the background |
| **Hot‑domain prefetch** | Domains you hit often are refreshed before their TTL runs out, so they stay warm at ~0.2 ms |
| **Hedged upstream (250 ms)** | If the primary DoH / DoT server is slow on a cold connection, the fallback server is raced automatically; the encrypted connection still completes and is reused |
| **Singleflight coalescing** | Many identical in‑flight queries become **one** upstream request |
| **4 block modes** | `Null IP` · `NXDOMAIN` · `NODATA` · `REFUSED`, with EDNS0 preserved |
| **DNS rebinding protection** | Blocks public domains that resolve to private / LAN IPs (`.local`, `.lan`, `.home` etc. stay exempt) |
| **SafeSearch enforcement** | Optional forced SafeSearch for Google, YouTube, Bing and DuckDuckGo |
| **DoT bypass guard** | Port 853 is rejected so apps can't silently skip filtering with their own DNS‑over‑TLS |
| **DNS benchmark & leak test** | Built into the WebUI — pick the fastest upstream and confirm nothing leaks |
| **IPv6 / 5G coverage** | UDP + TCP 53 are captured on IPv6 too, with a clear warning if the kernel lacks support |

</details>

<details>
<summary><b>🔓 HTTPS filtering (per‑app MITM)</b> — cosmetic blocking inside apps and browsers</summary>
<br>

- **Opt‑in per app** — only the apps you pick are filtered; everything else gets DNS blocking only.
- **Parallel TLS handshakes**, `TCP_NODELAY`, 32 KB buffers and a **1024‑entry TLS 1.3 session cache** for near‑native page loads.
- **Gzip + Brotli aware** — compressed HTML is decoded in pure Rust, cleaned and served back.
- **Smart passthrough** — video / download CDNs (YouTube, Netflix, Twitch, Steam, GitHub…), banking, payment and government domains are never intercepted. Add your own in **Bypassed Domains**.
- **Happy‑Eyeballs upstream** — races alternate IPs so a dead anycast address never hangs a page.
- **CSP‑nonce aware injection** — scripts and styles still run on strict sites like Facebook, Instagram, X and YouTube.
- **ECH handling** — HTTPS/SVCB records are answered with `NODATA` so filtered apps fall back to normal TLS.
- **Android 10 → 17+ CA install** — the root CA is mounted into the Conscrypt APEX store on newer Android, and into the system store on older versions.

</details>

<details>
<summary><b>🧱 Anti‑adblock & annoyance killer</b> — the walls other blockers can't remove</summary>
<br>

- **Ad‑Shield, Admiral, Blockthrough, Funding Choices** walls removed — including walls hidden inside **closed Shadow DOM**.
- **Server‑side loader stripping** — known anti‑adblock and consent‑loader `<script>` tags are removed before the browser ever parses them (no black‑screen blink).
- **Bait stubs** — anti‑adblock probes get a harmless `200 OK`, so sites think nothing is blocked. Real adblock test sites are exempt, so benchmark scores stay honest.
- **Nag dialogs muted** — "please disable your adblocker" `alert()` / `confirm()` pop‑ups are silently suppressed.
- **Cookie & consent popups** — always‑on rules for 30+ consent platforms (OneTrust, Cookiebot, Didomi, Sourcepoint, Usercentrics, Quantcast…), a smart generic banner detector, and automatic scroll‑unlock.
- **Empty ad‑space cleaner** — collapses leftover "Advertisement" boxes so pages don't have holes.

</details>

<details>
<summary><b>🎯 Element picker & user scripts</b> — block anything, your way</summary>
<br>

- **uBlock‑style element picker** — a floating 🎯 button in your browser. Tap any ad or popup, adjust with **Parent**, then **Block Forever**. The rule is saved and applied instantly.
- **Stable selectors** — the picker skips random CSS‑in‑JS hash classes and prefers IDs, `data-testid`, ARIA labels and structural paths, so rules keep working.
- **Built‑in site scripts** — `ad-space-cleaner`, `social-web-clean`, `youtube-clean` and `reddit-web-clean`.
- **Your own scripts** — add domain‑matched JavaScript; it's kept across updates.

</details>

<details>
<summary><b>🕵️ Privacy shield</b> — fewer ways to track you</summary>
<br>

- **WebRTC IP‑leak protection** — your real IP is scrubbed from WebRTC candidates.
- **URL tracking stripper** — removes `utm_*`, `fbclid`, `gclid`, `msclkid`, `igshid` and more, while keeping login / OAuth parameters intact.
- **Header hardening** — strips `X-Client-Data` and full‑version client hints, adds `Sec-GPC: 1` (Global Privacy Control).
- **Anti‑fingerprinting** — neutralises the Battery API and `<a ping>` tracking.

</details>

<details>
<summary><b>🔐 Root VPN, proxy & DPI bypass</b> — without using Android's VPN slot</summary>
<br>

| Feature | What it does |
| :--- | :--- |
| **Pure‑Rust kernel WireGuard** | Talks to the kernel over Generic Netlink — no `wg` binary needed |
| **Multi‑profile switching** | Save NordVPN, Mullvad, ProtonVPN, WARP, SOCKS5 or HTTP profiles with country flags; switch in one tap |
| **NordVPN endpoint matching** | Round‑robin hostnames are resolved to the exact server matching your `.conf` key |
| **Kill Switch** | Non‑tunnel traffic is rejected if the tunnel drops |
| **Include / Exclude modes** | Route only chosen apps through the VPN, or exclude apps from it |
| **Proxy chaining** | HTTPS and DoH / DoT upstreams can go through SOCKS5 or HTTP CONNECT |
| **SNI proxy (no VPN, no MITM)** | Forward selected TLS traffic through an SNI proxy, per app |
| **SNI spoofing (DPI bypass)** | Send a different SNI in the ClientHello while still verifying the real server certificate |
| **Live public‑proxy finder** | Scans 7 public sources in parallel, tests real TLS / speed / ping, and lets you use one in a tap |
| **Wi‑Fi ⇄ 5G auto‑recovery** | Routes, DNS sockets and the tunnel are refreshed automatically when your network changes |

</details>

<details>
<summary><b>🔥 Firewall, gaming & per‑app control</b></summary>
<br>

- **Per‑app firewall** — block Wi‑Fi, mobile data or both; enforced even when WireGuard is on.
- **Per‑app exclusion** — one tap removes an app from DNS, HTTPS, DoT blocking and the VPN.
- **Gaming bypass** — selected games skip HTTPS filtering and QUIC rules for zero added jitter.
- **Real app names & icons** — including Play Store split‑APK apps, with **User / System / All** filters.

</details>

<details>
<summary><b>📊 Insights</b></summary>
<br>

- **Top apps** — requests and blocks attributed to each app via its UID.
- **Top blocked domains** — grouped by site, with subdomain counts.
- **Traffic destinations** — see which countries your traffic goes to.
- **Live query log** — RAM‑only, pausable, never written to flash.
- **Persistent stats** — counters survive restarts and updates.

</details>

<details>
<summary><b>⚙️ Reliability, battery & updates</b></summary>
<br>

- **Self‑healing daemon** — DNS, HTTPS and API tasks restart automatically with exponential backoff if anything crashes.
- **Never frozen by Android** — `oom_score_adj = -1000` and root cgroups, so ColorOS / HANS / LMKD can't freeze filtering in the background.
- **Battery friendly** — no idle shell polling, no idle disk writes, and the WebUI stops polling when hidden.
- **Compact rule engine** — sorted domain arena with binary search and parent‑domain pruning keeps 497k+ rules at ~38 MB.
- **Network tuning** — optional TCP BBR, TCP Fast Open and 5G / hotspot‑safe kernel settings.
- **1‑tap in‑app updates** — download, verify and install from GitHub Releases with a progress bar; no reboot.
- **Backup & restore** — export / import your full config as JSON; uninstall keeps a backup of config, WireGuard keys and custom lists.
- **Secured local API** — random token on first start, strict CORS allowlist.
- **Curated filter presets** — AdGuard, HaGeZi, OISD, StevenBlack, EasyList and more, auto‑refreshed every 24 h.

</details>

<br>

## 📊 Why IHateAds?

<div align="center">

| | **IHateAds** `v1.0.104` | Typical Java / Kotlin VPN blocker |
| :--- | :---: | :---: |
| 🧠 **RAM with 497k+ rules** | **~38 MB** | 180–270 MB |
| 🔋 **Idle CPU** | **0.0 %** | Periodic GC + wakelocks |
| 💾 **Log writes to flash** | **0** — RAM only | Continuous disk logs |
| ⏱️ **Install time** | **< 1 s**, no reboot | APK install + VPN setup |
| 🔑 **Android VPN slot** | **Free**, even with WireGuard on | Taken — blocks other VPNs |

</div>

<br>

## 📦 Install in 3 steps

<table>
<tr>
<td align="center" width="33%">

### 1️⃣
**Download**

Grab the latest<br>`ihateads-*-universal.zip`<br>from [Releases](https://github.com/ash-iir/ihateads/releases/latest)

</td>
<td align="center" width="33%">

### 2️⃣
**Flash**

Install it in<br>**KernelSU**, **APatch**<br>or **Magisk**

</td>
<td align="center" width="33%">

### 3️⃣
**Done**

Protection is live —<br>**no reboot needed**

</td>
</tr>
</table>

> [!TIP]
> Open the WebUI from the WebUI button in **KernelSU / APatch** (on **Magisk**, use a WebUI host app such as **MMRL** or **KsuWebUI**). The module's **Action** button refreshes all enabled filter lists right away and shows the result for each list.

<br>

## 🖥️ The WebUI

A native‑feeling **AMOLED dark** control panel, built into the module — no extra app to install.

| Tab | What you get |
| :--- | :--- |
| **Dashboard** | Protection status, top apps, top blocked domains, traffic destinations |
| **Filters** | Blocklists, browser shields and user scripts |
| **HTTPS** | Per‑app HTTPS filtering and the per‑app Wi‑Fi / 5G firewall |
| **Logs** | Live DNS query log with real app names & icons |
| **Settings** | WireGuard / proxy, Kill Switch, gaming bypass, DNS benchmark & leak test, auto‑update |

<br>

## ❓ FAQ

<details>
<summary><b>Do I need root?</b></summary>
<br>
Yes. IHateAds is a root module for KernelSU, APatch or Magisk. That's what lets it filter without occupying Android's VPN slot.
</details>

<details>
<summary><b>Can I still use another VPN app?</b></summary>
<br>
Yes. IHateAds never takes the VPN slot — not even when its own WireGuard is on — so any VPN app keeps working alongside it.
</details>

<details>
<summary><b>Does HTTPS filtering touch every app?</b></summary>
<br>
No. HTTPS (MITM) filtering only applies to the apps you pick in the HTTPS tab. Everything else gets DNS‑level blocking only.
</details>

<details>
<summary><b>Will banking or payment apps break?</b></summary>
<br>
No. Banking, payment and government domains are on a built‑in passthrough list and are never intercepted. You can add any other domain under <b>Bypassed Domains</b>.
</details>

<details>
<summary><b>Does HTTPS filtering slow down video or downloads?</b></summary>
<br>
No. Video and download CDNs (YouTube, Netflix, Twitch, Steam, GitHub and more) pass straight through without MITM, using 64 KB streaming buffers.
</details>

<details>
<summary><b>Will it lag my games?</b></summary>
<br>
Add the game under <b>Gaming bypass</b> and it skips HTTPS filtering and QUIC rules completely, so there's no added jitter.
</details>

<details>
<summary><b>Will IHateAds ever cut my internet?</b></summary>
<br>
It is built to fail open. If the daemon stops or a listener is not ready, its redirect rules are removed and your traffic flows normally, unfiltered, until it is back. A supervisor checks it every few seconds.
</details>

<details>
<summary><b>I use Private DNS (e.g. one.one.one.one). Does it still work?</b></summary>
<br>
Yes, your internet keeps working. With Private DNS set to a hostname (strict), Android sends DNS straight to that server, so IHateAds leaves it alone and DNS‑level blocking is skipped. For full blocking, set Private DNS to Off or Automatic.
</details>

<details>
<summary><b>Do video calls work in the browser?</b></summary>
<br>
Yes. Since v1.0.103, Privacy Shield no longer breaks WebRTC, so Google Meet, Discord, WhatsApp Web and similar calls work with it on.
</details>

<details>
<summary><b>Can I use the WebUI in my language?</b></summary>
<br>
Yes. The WebUI speaks 16 languages: English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어 and Tiếng Việt. It starts in your phone's language; change it any time under <b>Settings → System → Language</b>. Translation fixes are welcome as GitHub issues.
</details>

<details>
<summary><b>How do I update?</b></summary>
<br>
Tap update in the WebUI, or let your root manager pick it up — the module ships an <code>updateJson</code>. Updates apply with no reboot.
</details>

<details>
<summary><b>Where is my data stored?</b></summary>
<br>
Config and state live in <code>/data/adb/ihateads/</code> (<code>config.json</code>, <code>stats.json</code>, <code>wg*.conf</code>, <code>cacerts/</code>). Logs stay in RAM and are never written to flash.
</details>

<br>

## 🧩 Under the hood

<details>
<summary><b>Architecture & traffic flow</b></summary>

```text
Apps ──▶ iptables / ip6tables (OUTPUT / TPROXY)
           ├─ Port 53        ──▶ ihateadsd DNS (cache · block · SafeSearch · rebinding) ──▶ DoH / DoT
           ├─ Port 80 / 443  ──▶ ihateadsd HTTPS MITM (selected apps · cosmetic · user scripts)
           ├─ Port 853       ──▶ REJECT (stops opportunistic DoT bypass)
           └─ Filter         ──▶ IHATEADS_FW (Wi‑Fi / 5G) + IHATEADS_WG_KS (Kill Switch)
```

- **Daemon:** `/data/adb/modules/ihateads/bin/ihateadsd` — stripped Rust binary, `oom_score_adj = -1000`, root cgroups.
- **Config & state:** `/data/adb/ihateads/`

</details>

<details>
<summary><b>Build from source</b></summary>

```bash
# On‑device ARM64 release build + module ZIP
cargo build --release
bash build_module.sh
```

Universal 4‑ABI ZIPs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) are cross‑compiled by GitHub Actions on every release tag.

</details>

<br>

---

<div align="center">

**If IHateAds saved you from one more ad, drop a ⭐ — it really helps.**

<sub>Made with 🦀 Rust · Released under the <a href="LICENSE">MIT License</a></sub>

</div>
