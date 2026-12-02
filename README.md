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

[Features](#-features) · [Why IHateAds](#-why-ihateads) · [Install](#-install-in-3-steps) · [WebUI](#-the-webui) · [FAQ](#-faq) · [Changelog](CHANGELOG.md)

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

## 📊 Why IHateAds?

<div align="center">

| | **IHateAds** `v1.0.79` | Typical Java / Kotlin VPN blocker |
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
> Open the WebUI straight from **KernelSU / APatch**. On **Magisk**, tap **Action** or visit **`http://127.0.0.1:15380`** in your browser.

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
